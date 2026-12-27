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
import hashlib
import json
import subprocess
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
    verb: str = "attest",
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
            print("%s: wrote %s (%s)" % (verb, out, summary.get("predicate_type", "")))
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
# layout
# --------------------------------------------------------------------------- #


def _layout_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness layout",
        description="Sign and verify in-toto v1.0 layouts and link metadata.",
    )
    sub = parser.add_subparsers(dest="verb", required=True)

    sign = sub.add_parser("sign", help="sign a layout or link body")
    sign.add_argument("body", type=Path, help="layout or link body JSON (the signed object)")
    sign.add_argument("--key", required=True, help="Ed25519 private key, 64 hex characters")
    sign.add_argument("--out", type=Path, default=None, help="write signed metadata JSON to this path")
    sign.add_argument("--json", action="store_true", help="print a JSON summary")

    verify = sub.add_parser("verify", help="verify a signed layout against link metadata")
    verify.add_argument("layout", type=Path, help="signed layout metadata JSON")
    verify.add_argument(
        "--link", action="append", default=[], type=Path, help="link metadata, envelope or bundle (repeatable)"
    )
    verify.add_argument(
        "--owner-key", action="append", default=[], help="layout owner Ed25519 public key, 64 hex (repeatable)"
    )
    verify.add_argument("--owner-keys", type=Path, default=None, help="JSON file of owner public keys (mapping or array)")
    verify.add_argument(
        "--sublayout", action="append", default=[], metavar="STEP=FILE", help="signed sublayout metadata for a step"
    )
    verify.add_argument("--run-inspections", action="store_true", help="execute inspection commands (requires --artifacts)")
    verify.add_argument("--artifacts", type=Path, default=None, help="directory holding the final artifacts for inspections")
    verify.add_argument("--now", type=int, default=None, help="Unix seconds for the expiry check (default: current time)")
    verify.add_argument("--json", action="store_true", help="print the verification result as JSON")
    return parser


def _load_documents(path: Path) -> list[Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CliError("cannot read %s: %s" % (path, exc)) from exc
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        documents: list[Any] = []
        for number, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                documents.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise CliError("cannot parse %s line %d: %s" % (path, number, exc)) from exc
        if not documents:
            raise CliError("%s is empty" % path)
        return documents
    if isinstance(parsed, list):
        return parsed
    return [parsed]


def _layout_main(argv: list[str]) -> int:
    from attestation import (
        AttestationError,
        LAYOUT_TYPE,
        LINK_TYPE,
        sign_metadata,
        validate_layout,
        validate_link_metadata,
        verify_layout,
    )

    args = _layout_parser().parse_args(argv)
    try:
        if args.verb == "sign":
            body = _read_json(args.body, "layout or link body")
            if not isinstance(body, Mapping):
                raise CliError("body must be a JSON object")
            if body.get("_type") == LAYOUT_TYPE:
                validate_layout(body)
                kind = "layout"
            elif body.get("_type") == LINK_TYPE:
                validate_link_metadata(body)
                kind = "link"
            else:
                raise CliError("body _type must be 'layout' or 'link'")
            metadata = sign_metadata(body, args.key)
            text = json.dumps(metadata, indent=2, sort_keys=True) + "\n"
            if args.out is not None:
                try:
                    args.out.write_text(text, encoding="utf-8")
                except OSError as exc:
                    raise CliError("cannot write %s: %s" % (args.out, exc)) from exc
            else:
                sys.stdout.write(text)
            if args.json:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "kind": kind,
                            "keyid": metadata["signatures"][0]["keyid"],
                            "out": str(args.out) if args.out is not None else None,
                        },
                        sort_keys=True,
                    )
                )
            return EXIT_OK

        layout_metadata = _read_json(args.layout, "layout metadata")
        links: list[Any] = []
        for path in args.link:
            links.extend(_load_documents(path))
        trusted = _load_trusted_keys(args.owner_keys, args.owner_key)
        if not trusted:
            raise CliError("layout verify requires --owner-key or --owner-keys")
        sublayouts: dict[str, list[Any]] = {}
        for value in args.sublayout:
            step, separator, rest = value.partition("=")
            if not separator or not step or not rest:
                raise CliError("--sublayout must be STEP=FILE, got %r" % (value,))
            sublayouts.setdefault(step, []).append(_read_json(Path(rest), "sublayout metadata"))
        if args.run_inspections and args.artifacts is None:
            raise CliError("--run-inspections requires --artifacts DIR")
        now = int(time.time()) if args.now is None else args.now
        result = verify_layout(
            layout_metadata,
            links,
            owner_keys=list(trusted.values()),
            now=now,
            run_inspections=args.run_inspections,
            artifact_dir=args.artifacts,
            sublayouts=sublayouts or None,
        )
    except AttestationError as exc:
        sys.stderr.write("layout refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("layout error: %s\n" % exc)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    else:
        print(
            "layout %s: %d step(s), %d inspection(s), digest %s"
            % ("ok" if result.ok else "REFUSED", len(result.steps), len(result.inspections), result.layout_digest[:16])
        )
        for item in result.steps:
            suffix = " " + item.detail if item.detail else ""
            print(
                "  step %-16s %s signers=%d/%d%s"
                % (item.name, "ok" if item.ok else "FAIL", len(item.signers), item.threshold, suffix)
            )
        for item in result.inspections:
            suffix = " " + item.detail if item.detail else ""
            print("  inspect %-13s %s%s" % (item.name, "ok" if item.ok else "FAIL", suffix))
        for error in result.errors:
            print("  error: %s" % error)
    return EXIT_OK if result.ok else EXIT_REFUSED


# --------------------------------------------------------------------------- #
# run, record, sign
# --------------------------------------------------------------------------- #


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_paths(paths: Sequence[Path]) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for path in paths:
        if path.is_dir():
            for file in sorted(item for item in path.rglob("*") if item.is_file()):
                result[file.as_posix()] = {"sha256": _sha256_file(file)}
        elif path.is_file():
            result[path.as_posix()] = {"sha256": _sha256_file(path)}
        else:
            raise CliError("no such file or directory: %s" % path)
    return result


def _run_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness run",
        description="Record a signed Link v0.3 attestation for a step (materials, products, command).",
    )
    parser.add_argument("--step", required=True, help="step name")
    parser.add_argument("--key", required=True, help="Ed25519 private key, 64 hex characters")
    parser.add_argument("--keyid", default=None, help="keyid (must equal sha256(pubkey) when given)")
    parser.add_argument("--material", action="append", default=[], type=Path, help="material file or directory (repeatable)")
    parser.add_argument("--product", action="append", default=[], type=Path, help="product file or directory (repeatable)")
    parser.add_argument("--command", nargs=argparse.REMAINDER, default=[], help="command argv recorded in the link (must be the last option)")
    parser.add_argument("--execute", action="store_true", help="run --command between hashing materials and products")
    parser.add_argument("--out", type=Path, default=None, help="write the DSSE envelope JSON to this path")
    parser.add_argument("--json", action="store_true", help="print a JSON summary")
    return parser


def _run_main(argv: list[str]) -> int:
    from attestation import (
        AttestationError,
        PAYLOAD_TYPE_GENERIC,
        PREDICATE_LINK_V03,
        make_statement,
        parse_envelope,
        sign_envelope,
        validate_predicate,
        validate_statement,
    )
    from verifier.verify_witness import canonicalise

    args = _run_parser().parse_args(argv)
    command = list(args.command)
    try:
        if args.execute and not command:
            raise CliError("--execute requires --command")
        materials = _hash_paths(args.material)
        if args.execute:
            try:
                completed = subprocess.run(command, capture_output=True, text=True, check=False)
            except OSError as exc:
                raise CliError("cannot execute %r: %s" % (command[0], exc)) from exc
            if completed.returncode != 0:
                sys.stderr.write("run refused: command exited %d\n" % completed.returncode)
                return EXIT_REFUSED
        products = _hash_paths(args.product)
        predicate = {
            "name": args.step,
            "command": command,
            "materials": [{"name": name, "digest": digest} for name, digest in sorted(materials.items())],
            "byproducts": {},
            "environment": {},
        }
        statement = make_statement(
            [{"name": name, "digest": digest} for name, digest in sorted(products.items())],
            PREDICATE_LINK_V03,
            predicate,
        )
        validated = validate_statement(statement)
        validate_predicate(
            validated.predicate_type, validated.predicate, subjects=[item.to_json() for item in validated.subject]
        )
        envelope = sign_envelope(PAYLOAD_TYPE_GENERIC, canonicalise(statement), args.key, keyid=args.keyid)
        parsed = parse_envelope(envelope)
        summary = {
            "ok": True,
            "step": args.step,
            "predicate_type": validated.predicate_type,
            "materials": sorted(materials),
            "products": sorted(products),
            "command": command,
            "keyid": parsed.signatures[0].keyid,
            "envelope_sha256": parsed.digest_sha256(),
            "out": str(args.out) if args.out is not None else None,
        }
        return _emit_envelope(envelope, out=args.out, as_json=args.json, summary=summary, verb="run")
    except AttestationError as exc:
        sys.stderr.write("run refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("run error: %s\n" % exc)
        return EXIT_USAGE


def _record_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness record",
        description="Two-phase link recording: start hashes materials, stop hashes products.",
    )
    sub = parser.add_subparsers(dest="verb", required=True)
    start = sub.add_parser("start", help="hash materials and write a signed unfinished link")
    start.add_argument("--step", required=True, help="step name")
    start.add_argument("--key", required=True, help="Ed25519 private key, 64 hex characters")
    start.add_argument("--material", action="append", default=[], type=Path, help="material file or directory (repeatable)")
    start.add_argument("--out", type=Path, default=None, help="unfinished link path (default: .<step>.<keyid8>.link-unfinished)")
    start.add_argument("--json", action="store_true", help="print a JSON summary")
    stop = sub.add_parser("stop", help="hash products and emit the signed Link v0.3 attestation")
    stop.add_argument("--step", required=True, help="step name")
    stop.add_argument("--key", required=True, help="Ed25519 private key, 64 hex characters")
    stop.add_argument("--product", action="append", default=[], type=Path, help="product file or directory (repeatable)")
    stop.add_argument("--unfinished", type=Path, default=None, help="unfinished link path (default: .<step>.<keyid8>.link-unfinished)")
    stop.add_argument("--out", type=Path, default=None, help="write the DSSE envelope JSON to this path")
    stop.add_argument("--json", action="store_true", help="print a JSON summary")
    return parser


def _record_main(argv: list[str]) -> int:
    from attestation import (
        AttestationError,
        LINK_TYPE,
        PAYLOAD_TYPE_GENERIC,
        PREDICATE_LINK_V03,
        in_toto_keyid,
        make_statement,
        parse_envelope,
        sign_envelope,
        sign_metadata,
        validate_link_metadata,
        validate_predicate,
        validate_statement,
        verify_metadata_signatures,
    )
    from verifier.verify_witness import canonicalise, public_key_hex

    args = _record_parser().parse_args(argv)
    try:
        pubkey = public_key_hex(args.key)
        keyid = in_toto_keyid(pubkey)
        default_path = Path(".%s.%s.link-unfinished" % (args.step, keyid[:8]))
        if args.verb == "start":
            materials = _hash_paths(args.material)
            body = {
                "_type": LINK_TYPE,
                "name": args.step,
                "materials": materials,
                "products": {},
                "command": [],
                "byproducts": {},
                "environment": {},
            }
            metadata = sign_metadata(body, args.key)
            out = args.out if args.out is not None else default_path
            try:
                out.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            except OSError as exc:
                raise CliError("cannot write %s: %s" % (out, exc)) from exc
            summary = {
                "ok": True,
                "verb": "record start",
                "step": args.step,
                "keyid": keyid,
                "materials": sorted(materials),
                "out": str(out),
            }
            if args.json:
                print(json.dumps(summary, sort_keys=True))
            else:
                print("record start: wrote %s (%d material(s))" % (out, len(materials)))
            return EXIT_OK

        unfinished_path = args.unfinished if args.unfinished is not None else default_path
        metadata = _read_json(unfinished_path, "unfinished link")
        if not isinstance(metadata, Mapping) or not isinstance(metadata.get("signed"), Mapping):
            raise CliError("unfinished link must be signed metadata")
        if not verify_metadata_signatures(metadata, [pubkey]):
            raise CliError("unfinished link signature does not verify with the given key")
        link = validate_link_metadata(metadata["signed"])
        if link.name != args.step:
            raise CliError("unfinished link is for step %r, not %r" % (link.name, args.step))
        products = _hash_paths(args.product)
        predicate = {
            "name": args.step,
            "command": list(link.command),
            "materials": [{"name": name, "digest": digest} for name, digest in sorted(link.materials.items())],
            "byproducts": dict(link.byproducts),
            "environment": dict(link.environment),
        }
        statement = make_statement(
            [{"name": name, "digest": digest} for name, digest in sorted(products.items())],
            PREDICATE_LINK_V03,
            predicate,
        )
        validated = validate_statement(statement)
        validate_predicate(
            validated.predicate_type, validated.predicate, subjects=[item.to_json() for item in validated.subject]
        )
        envelope = sign_envelope(PAYLOAD_TYPE_GENERIC, canonicalise(statement), args.key)
        parsed = parse_envelope(envelope)
        summary = {
            "ok": True,
            "step": args.step,
            "predicate_type": validated.predicate_type,
            "materials": sorted(link.materials),
            "products": sorted(products),
            "keyid": parsed.signatures[0].keyid,
            "envelope_sha256": parsed.digest_sha256(),
            "out": str(args.out) if args.out is not None else None,
        }
        return _emit_envelope(envelope, out=args.out, as_json=args.json, summary=summary, verb="record stop")
    except AttestationError as exc:
        sys.stderr.write("record refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("record error: %s\n" % exc)
        return EXIT_USAGE


def _sign_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness sign",
        description="Add a signature to layout/link metadata, or verify metadata signatures.",
    )
    parser.add_argument("file", type=Path, help="metadata JSON file")
    parser.add_argument("--key", action="append", default=[], help="Ed25519 private key (sign) or public key (--verify), 64 hex (repeatable)")
    parser.add_argument("--verify", action="store_true", help="verify signatures instead of signing")
    parser.add_argument("--out", type=Path, default=None, help="write signed metadata here (default: in place)")
    parser.add_argument("--json", action="store_true", help="print a JSON summary")
    return parser


def _sign_main(argv: list[str]) -> int:
    from attestation import (
        AttestationError,
        canonical_json_olpc,
        in_toto_keyid,
        verify_metadata_signatures,
    )
    from verifier.verify_witness import _crypto, public_key_hex

    args = _sign_parser().parse_args(argv)
    try:
        if not args.key:
            raise CliError("sign requires at least one --key")
        metadata = _read_json(args.file, "metadata")
        if not isinstance(metadata, Mapping) or not isinstance(metadata.get("signed"), Mapping):
            raise CliError("metadata must be a JSON object with a signed object")
        if args.verify:
            valid: list[str] = []
            missing: list[str] = []
            for pubkey in args.key:
                signers = verify_metadata_signatures(metadata, [pubkey])
                if signers:
                    valid.extend(signers)
                else:
                    missing.append(in_toto_keyid(pubkey))
            ok = not missing
            summary = {"ok": ok, "valid_keyids": sorted(set(valid)), "missing_keyids": missing}
            if args.json:
                print(json.dumps(summary, sort_keys=True))
            else:
                print("signatures %s: valid=%s missing=%s" % ("ok" if ok else "INVALID", ",".join(sorted(set(valid))) or "-", ",".join(missing) or "-"))
            return EXIT_OK if ok else EXIT_REFUSED
        crypto = _crypto()
        signatures = list(metadata.get("signatures") or [])
        message = canonical_json_olpc(metadata["signed"])
        for private_hex in args.key:
            try:
                private = crypto["Ed25519PrivateKey"].from_private_bytes(bytes.fromhex(private_hex.strip()))
            except (ValueError, TypeError) as exc:
                raise CliError("invalid private key: %s" % exc) from exc
            pubkey = public_key_hex(private_hex)
            keyid = in_toto_keyid(pubkey)
            signature = private.sign(message).hex()
            signatures = [item for item in signatures if not (isinstance(item, Mapping) and item.get("keyid") == keyid)]
            signatures.append({"keyid": keyid, "sig": signature})
        signed = {"signatures": signatures, "signed": metadata["signed"]}
        out = args.out if args.out is not None else args.file
        try:
            out.write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except OSError as exc:
            raise CliError("cannot write %s: %s" % (out, exc)) from exc
        summary = {"ok": True, "keyids": [item["keyid"] for item in signatures], "out": str(out)}
        if args.json:
            print(json.dumps(summary, sort_keys=True))
        else:
            print("sign: wrote %s (%d signature(s))" % (out, len(signatures)))
        return EXIT_OK
    except AttestationError as exc:
        sys.stderr.write("sign refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("sign error: %s\n" % exc)
        return EXIT_USAGE


# --------------------------------------------------------------------------- #
# trust
# --------------------------------------------------------------------------- #


def _trust_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness trust",
        description="Verify trust roots offline: TUF metadata chains and Sigstore bundles.",
    )
    sub = parser.add_subparsers(dest="verb", required=True)

    tuf = sub.add_parser("tuf", help="verify a TUF root/targets/snapshot/timestamp chain offline")
    tuf.add_argument("--root", required=True, type=Path, help="root metadata JSON")
    tuf.add_argument("--trusted-root", type=Path, default=None, help="previously trusted root metadata JSON")
    tuf.add_argument("--targets", type=Path, default=None, help="targets metadata JSON")
    tuf.add_argument("--snapshot", type=Path, default=None, help="snapshot metadata JSON")
    tuf.add_argument("--timestamp", type=Path, default=None, help="timestamp metadata JSON")
    tuf.add_argument("--raw-targets", type=Path, default=None, help="exact targets.json bytes for length/hash checks")
    tuf.add_argument("--raw-snapshot", type=Path, default=None, help="exact snapshot.json bytes for length/hash checks")
    tuf.add_argument("--target-file", action="append", default=[], metavar="NAME=PATH", help="verify a target file against targets metadata (repeatable)")
    tuf.add_argument("--trusted-version", action="append", default=[], metavar="ROLE=N", help="rollback floor for targets/snapshot/timestamp (repeatable)")
    tuf.add_argument("--now", type=int, default=None, help="Unix seconds for expiry checks (default: current time)")
    tuf.add_argument("--json", action="store_true", help="print the verification result as JSON")

    sigstore = sub.add_parser("sigstore", help="verify a Sigstore bundle or PEP 740 provenance offline")
    sigstore.add_argument("document", type=Path, help="Sigstore bundle or PEP 740 provenance JSON")
    sigstore.add_argument("--trusted-root", required=True, type=Path, help="Sigstore trusted_root.json")
    sigstore.add_argument("--identity", default=None, help="required certificate SAN email or URI")
    sigstore.add_argument("--issuer", default=None, help="required Fulcio issuer")
    sigstore.add_argument("--now", type=int, default=None, help="Unix seconds used when no tlog entry is present")
    sigstore.add_argument("--json", action="store_true", help="print the verification results as JSON")
    return parser


def _trust_main(argv: list[str]) -> int:
    from attestation import (
        AttestationError,
        parse_trusted_root,
        verify_sigstore_document,
        verify_target_file,
        verify_tuf_chain,
    )

    args = _trust_parser().parse_args(argv)
    try:
        if args.verb == "sigstore":
            document = _read_json(args.document, "Sigstore document")
            trusted_root = parse_trusted_root(_read_json(args.trusted_root, "trusted root"))
            results = verify_sigstore_document(
                document,
                trusted_root,
                identity=args.identity,
                issuer=args.issuer,
                now=args.now,
            )
            ok = bool(results) and all(item.ok for item in results)
            if args.json:
                print(json.dumps({"ok": ok, "results": [item.as_dict() for item in results]}, indent=2, sort_keys=True))
            else:
                for index, item in enumerate(results):
                    statement = item.statement or {}
                    print(
                        "sigstore[%d] %s: %s, %d tlog entr%s, identity %s"
                        % (
                            index,
                            "ok" if item.ok else "REFUSED",
                            statement.get("predicateType", "?"),
                            len(item.entries),
                            "y" if len(item.entries) == 1 else "ies",
                            (item.identity.uris or item.identity.emails or ("issuer=" + str(item.identity.issuer),))[0]
                            if item.identity is not None
                            else "-",
                        )
                    )
                    for error in item.errors:
                        print("  error: %s" % error)
            return EXIT_OK if ok else EXIT_REFUSED
        if args.verb == "tuf":
            root = _read_json(args.root, "root metadata")
            trusted_root = _read_json(args.trusted_root, "trusted root metadata") if args.trusted_root else None
            targets = _read_json(args.targets, "targets metadata") if args.targets else None
            snapshot = _read_json(args.snapshot, "snapshot metadata") if args.snapshot else None
            timestamp = _read_json(args.timestamp, "timestamp metadata") if args.timestamp else None
            raw: dict[str, bytes] = {}
            if args.raw_targets is not None:
                raw["targets"] = args.raw_targets.read_bytes()
            if args.raw_snapshot is not None:
                raw["snapshot"] = args.raw_snapshot.read_bytes()
            trusted_versions: dict[str, int] = {}
            for value in args.trusted_version:
                role, separator, number = value.partition("=")
                if not separator or role not in ("targets", "snapshot", "timestamp") or not number.isdigit():
                    raise CliError("--trusted-version must be ROLE=N with ROLE in targets/snapshot/timestamp")
                trusted_versions[role] = int(number)
            now = int(time.time()) if args.now is None else args.now
            result = verify_tuf_chain(
                root,
                trusted_root=trusted_root,
                targets=targets,
                snapshot=snapshot,
                timestamp=timestamp,
                now=now,
                raw=raw or None,
                trusted_versions=trusted_versions or None,
            )
            checked: list[str] = []
            for value in args.target_file:
                name, separator, rest = value.partition("=")
                if not separator or not name or not rest:
                    raise CliError("--target-file must be NAME=PATH, got %r" % (value,))
                if not result.ok:
                    continue
                target = result.targets.get(name)
                if target is None:
                    raise CliError("target %r is not listed in targets metadata" % name)
                verify_target_file(target, Path(rest).read_bytes())
                checked.append(name)
            if args.json:
                payload = result.as_dict()
                payload["checked_targets"] = checked
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(
                    "tuf %s: root v%d, targets v%s, snapshot v%s, timestamp v%s"
                    % (
                        "ok" if result.ok else "REFUSED",
                        result.root_version,
                        result.targets_version if result.targets_version is not None else "-",
                        result.snapshot_version if result.snapshot_version is not None else "-",
                        result.timestamp_version if result.timestamp_version is not None else "-",
                    )
                )
                for name in sorted(result.targets):
                    print("  target %s" % name)
                for name in checked:
                    print("  verified target file %s" % name)
                for error in result.errors:
                    print("  error: %s" % error)
            return EXIT_OK if result.ok else EXIT_REFUSED
        raise CliError("unknown trust verb %r" % args.verb)
    except AttestationError as exc:
        sys.stderr.write("trust refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("trust error: %s\n" % exc)
        return EXIT_USAGE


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


_VERBS = ("anchor", "attest", "verify", "inspect", "layout", "run", "record", "sign", "trust", "conformance", "version")


def _print_help() -> None:
    print(
        "usage: dirgha-witness <verb> [options]\n\n"
        "verbs:\n"
        "  anchor       submit an epoch anchor hash to an RFC 3161 TSA or transparency log\n"
        "  attest       wrap a receipt, verdict or verification result in a signed in-toto attestation\n"
        "  verify       verify an in-toto attestation bundle against a Dirgha attestation policy\n"
        "  inspect      summarize a Statement, DSSE envelope or .intoto.jsonl bundle\n"
        "  layout       sign a layout or link body, or verify a signed layout against links\n"
        "  run          record a signed Link v0.3 attestation for a step\n"
        "  record       two-phase link recording: start hashes materials, stop hashes products\n"
        "  sign         add a signature to layout/link metadata, or verify metadata signatures\n"
        "  trust        verify TUF metadata chains and Sigstore bundles offline\n"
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
    if verb == "layout":
        return _layout_main(argv[1:])
    if verb == "run":
        return _run_main(argv[1:])
    if verb == "record":
        return _record_main(argv[1:])
    if verb == "sign":
        return _sign_main(argv[1:])
    if verb == "trust":
        return _trust_main(argv[1:])
    if verb == "conformance":
        return _conformance_main(argv[1:])
    if verb == "version":
        return _version_main(argv[1:])
    sys.stderr.write("unknown verb %r; expected one of %s\n" % (verb, ", ".join(_VERBS)))
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
