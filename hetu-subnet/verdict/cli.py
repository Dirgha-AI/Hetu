#!/usr/bin/env python3
"""CLI for the hetu-verdict/1 determinism slice.

Exit codes: 0 success/identical, 1 mismatch (``check``), 2 usage/input error.

    python3 verdict/cli.py evaluate --input request.json
    python3 verdict/cli.py evaluate --input request.json --impl node
    python3 verdict/cli.py generate --seed 20261219 --count 1000 --out cases.json
    python3 verdict/cli.py check --cases cases.json
    python3 verdict/cli.py check --seed 20261219 --count 1000
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verdict.check import INDEPENDENT_JS, check_cases  # noqa: E402
from verdict.generate import generate_document  # noqa: E402
from verdict.reference import VerdictInputError, evaluate_text  # noqa: E402

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2


def _load_cases(path: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("cannot read cases file: %s" % exc) from exc
    if isinstance(payload, dict) and isinstance(payload.get("cases"), list):
        cases = payload["cases"]
    elif isinstance(payload, list):
        cases = payload
    else:
        raise ValueError("cases file must be a JSON array or an object with a cases array")
    if not cases:
        raise ValueError("cases file contains no cases")
    return cases


def _cmd_evaluate(args: argparse.Namespace) -> int:
    try:
        raw = Path(args.input).read_bytes()
    except OSError as exc:
        sys.stderr.write("cannot read input: %s\n" % exc)
        return EXIT_USAGE
    try:
        if args.impl == "python":
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise VerdictInputError("invalid_json", str(exc)) from exc
            result = evaluate_text(text)
            canonical = result.canonical
        else:
            completed = subprocess.run(
                ["node", str(INDEPENDENT_JS), "evaluate", "--input", args.input],
                capture_output=True,
                check=False,
            )
            if completed.returncode != 0:
                sys.stderr.write(completed.stderr.decode("utf-8", "replace"))
                return EXIT_USAGE
            canonical = completed.stdout.rstrip(b"\n")
    except VerdictInputError as exc:
        sys.stderr.write(json.dumps({"error": {"code": exc.code, "detail": exc.detail}}) + "\n")
        return EXIT_USAGE
    output = canonical + b"\n"
    if args.out:
        try:
            Path(args.out).write_bytes(output)
        except OSError as exc:
            sys.stderr.write("cannot write output: %s\n" % exc)
            return EXIT_USAGE
    else:
        sys.stdout.buffer.write(output)
    return EXIT_OK


def _cmd_generate(args: argparse.Namespace) -> int:
    if args.count < 1:
        sys.stderr.write("--count must be >= 1\n")
        return EXIT_USAGE
    document = generate_document(args.seed, args.count)
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write("cannot write cases: %s\n" % exc)
            return EXIT_USAGE
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _cmd_check(args: argparse.Namespace) -> int:
    if args.cases:
        try:
            cases = _load_cases(args.cases)
        except ValueError as exc:
            sys.stderr.write("%s\n" % exc)
            return EXIT_USAGE
    else:
        if args.count < 1:
            sys.stderr.write("--count must be >= 1\n")
            return EXIT_USAGE
        cases = generate_document(args.seed, args.count)["cases"]
    try:
        summary = check_cases(cases, node=args.node)
    except RuntimeError as exc:
        sys.stderr.write("%s\n" % exc)
        return EXIT_USAGE
    if args.json:
        sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(
            "verdict determinism: %d/%d byte-identical\n"
            % (summary["identical"], summary["total"])
        )
        for mismatch in summary["mismatches"]:
            sys.stdout.write(
                "FAIL %s: %s\n" % (mismatch["case_id"], mismatch["detail"])
            )
    return EXIT_OK if summary["ok"] else EXIT_MISMATCH


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    evaluate = subparsers.add_parser("evaluate", help="evaluate one request document")
    evaluate.add_argument("--input", required=True, help="request JSON file")
    evaluate.add_argument("--impl", choices=("python", "node"), default="python")
    evaluate.add_argument("--out", help="write canonical bytes here (default stdout)")
    evaluate.set_defaults(func=_cmd_evaluate)

    generate = subparsers.add_parser("generate", help="emit seeded randomized cases")
    generate.add_argument("--seed", type=int, default=20261219)
    generate.add_argument("--count", type=int, default=1000)
    generate.add_argument("--out", help="write cases JSON here (default stdout)")
    generate.set_defaults(func=_cmd_generate)

    check = subparsers.add_parser(
        "check", help="compare Python reference and Node.js independent outputs"
    )
    check.add_argument("--cases", help="case file (default: generate --seed/--count)")
    check.add_argument("--seed", type=int, default=20261219)
    check.add_argument("--count", type=int, default=1000)
    check.add_argument("--node", default="node", help="node executable")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=_cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
