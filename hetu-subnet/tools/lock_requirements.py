#!/usr/bin/env python3
"""Hash-pinned lock generation and linting for the Hetu subnet.

The generator resolves the transitive closure of a top-level requirement set
for the running interpreter and platform, downloads the artifacts pip would
install (wheel plus, where pip can fetch it without a native build, the sdist),
and writes a ``--require-hashes`` requirements file carrying one sha256 per
artifact and one entry per installed distribution.  The emitted file installs
with no index access::

    pip install --require-hashes --no-index --find-links <wheelhouse> -r requirements.txt

``--check`` lints an existing lock offline; it is the function the CI gate and
the unit tests call, and it reports every unpinned, hashless or non-sha256
requirement it finds instead of stopping at the first one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

PROG = "lock_requirements.py"
REQUIRE_HASHES = "--require-hashes"
HASH_PREFIX = "--hash=sha256:"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9._+!-]*)$")
HASH_OPT_RE = re.compile(r"^--hash=([A-Za-z0-9-]+):([^\s]+)$")
WHEEL_SUFFIXES = (".whl", ".tar.gz", ".zip", ".tar.bz2", ".tar.xz", ".tgz")
PURE_WHEEL_SUFFIX = "-none-any.whl"


class LockError(RuntimeError):
    """A resolution, download or parse step failed."""


@dataclass(frozen=True)
class Artifact:
    filename: str
    sha256: str


@dataclass(frozen=True)
class LockedRequirement:
    name: str
    version: str
    hashes: tuple[str, ...] = ()
    line: int = 0


@dataclass
class LockFile:
    require_hashes: bool = False
    requirements: dict[str, LockedRequirement] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.require_hashes and not self.problems


def canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text: str) -> Iterable[tuple[int, str]]:
    """Yield (first line number, line) with comments and continuations folded."""
    buffered: list[str] = []
    first_line = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not buffered:
            first_line = number
        if line.endswith("\\"):
            buffered.append(line[:-1].strip())
            continue
        if line:
            buffered.append(line)
        joined = " ".join(part for part in buffered if part).strip()
        buffered = []
        if joined:
            yield first_line, joined
    if buffered:
        yield first_line, " ".join(buffered).strip()


def _parse_requirement_line(line: str) -> tuple[str, str, list[str]] | None:
    tokens = line.split()
    if not tokens:
        return None
    match = PIN_RE.match(tokens[0])
    if match is None:
        return None
    return match.group(1), match.group(2), tokens[1:]


def parse_lock_text(text: str, source: str = "<memory>") -> LockFile:
    lock = LockFile()
    for number, line in _logical_lines(text):
        if line == REQUIRE_HASHES:
            lock.require_hashes = True
            continue
        if line.startswith("--"):
            lock.problems.append(f"{source}:{number}: unsupported pip option {line!r}")
            continue
        parsed = _parse_requirement_line(line)
        if parsed is None:
            lock.problems.append(
                f"{source}:{number}: requirement {line!r} is not pinned as name==version"
            )
            continue
        name, version, options = parsed
        hashes: list[str] = []
        for option in options:
            hash_match = HASH_OPT_RE.match(option)
            if hash_match is None:
                lock.problems.append(
                    f"{source}:{number}: unsupported token {option!r} on {name}=={version}"
                )
                continue
            algorithm, digest = hash_match.groups()
            if algorithm != "sha256":
                lock.problems.append(
                    f"{source}:{number}: {name}=={version} uses {algorithm}; only sha256 is accepted"
                )
                continue
            if not HASH_RE.match(digest):
                lock.problems.append(
                    f"{source}:{number}: {name}=={version} has a malformed sha256 digest {digest!r}"
                )
                continue
            hashes.append(digest)
        key = canonical_name(name)
        if key in lock.requirements:
            lock.problems.append(f"{source}:{number}: duplicate requirement {name}")
            continue
        if not hashes:
            lock.problems.append(f"{source}:{number}: {name}=={version} has no --hash line")
        lock.requirements[key] = LockedRequirement(
            name=name, version=version, hashes=tuple(dict.fromkeys(hashes)), line=number
        )
    if not lock.require_hashes:
        lock.problems.append(f"{source}: missing {REQUIRE_HASHES} before any requirement")
    return lock


def parse_lock_file(path: str | os.PathLike[str]) -> LockFile:
    return parse_lock_text(Path(path).read_text(encoding="utf-8"), source=str(path))


def parse_requirements_file(path: str | os.PathLike[str]) -> dict[str, LockedRequirement]:
    lock = parse_lock_file(path)
    if not lock.ok:
        raise LockError("\n".join(lock.problems))
    return lock.requirements


def check_lock_text(text: str, source: str = "<memory>") -> list[str]:
    return parse_lock_text(text, source).problems


def check_lock_file(path: str | os.PathLike[str]) -> list[str]:
    return parse_lock_file(path).problems


def _python_version(python: str) -> str:
    out = subprocess.run(
        [python, "-c", "import platform,sys; print(platform.python_version())"],
        check=True,
        capture_output=True,
        text=True,
    )
    return out.stdout.strip()


def _pip_version(python: str) -> str:
    out = subprocess.run(
        [python, "-m", "pip", "--version"],
        check=True,
        capture_output=True,
        text=True,
    )
    return out.stdout.split()[1]


def _run(cmd: Sequence[str], what: str) -> None:
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip().splitlines()[-5:]
        raise LockError(f"{what} failed (exit {exc.returncode}): " + " | ".join(detail)) from exc


def resolve(python: str, requirements: Sequence[str], workdir: Path) -> list[dict]:
    report_path = workdir / "pip-report.json"
    cmd = [
        python,
        "-m",
        "pip",
        "install",
        "--dry-run",
        "--ignore-installed",
        "--no-input",
        "--disable-pip-version-check",
        "--quiet",
        "--report",
        str(report_path),
        *requirements,
    ]
    _run(cmd, "pip resolution")
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LockError(f"pip wrote no readable report: {exc}") from exc
    installs = report.get("install") or []
    if not installs:
        raise LockError("pip resolution returned an empty install set")
    return installs


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and path.name.endswith(WHEEL_SUFFIXES)
    )


def download_artifacts(
    python: str,
    installs: Sequence[dict],
    wheelhouse: Path,
    sdist_timeout: int | None,
) -> dict[str, tuple[Artifact, ...]]:
    artifacts: dict[str, tuple[Artifact, ...]] = {}
    for item in sorted(installs, key=lambda entry: canonical_name(entry["metadata"]["name"])):
        name = item["metadata"]["name"]
        version = item["metadata"]["version"]
        target = wheelhouse / f"{canonical_name(name)}-{version}"
        target.mkdir(parents=True, exist_ok=True)
        _run(
            [
                python,
                "-m",
                "pip",
                "download",
                "--no-deps",
                "--no-input",
                "--disable-pip-version-check",
                "--quiet",
                "--dest",
                str(target),
                f"{name}=={version}",
            ],
            f"artifact download for {name}=={version}",
        )
        files = _artifact_files(target)
        if not files:
            raise LockError(f"pip downloaded no artifact for {name}=={version}")
        has_sdist = any(not path.name.endswith(".whl") for path in files)
        pure = all(path.name.endswith(PURE_WHEEL_SUFFIX) for path in files if path.name.endswith(".whl"))
        if sdist_timeout is not None and not has_sdist and pure:
            try:
                subprocess.run(
                    [
                        python,
                        "-m",
                        "pip",
                        "download",
                        "--no-deps",
                        "--no-input",
                        "--disable-pip-version-check",
                        "--quiet",
                        "--no-binary=:all:",
                        "--dest",
                        str(target),
                        f"{name}=={version}",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=sdist_timeout,
                )
                files = _artifact_files(target)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass
        artifacts[canonical_name(name)] = tuple(
            Artifact(filename=path.name, sha256=_sha256(path)) for path in files
        )
    return artifacts


def render_lock(
    requirement_specs: Sequence[str],
    installs: Sequence[dict],
    artifacts: dict[str, tuple[Artifact, ...]],
    inputs: dict[str, str],
) -> str:
    lines = [
        "# Generated by hetu-subnet/tools/lock_requirements.py -- do not edit by hand.",
        "# Regenerate: python3 tools/lock_requirements.py --requirements <top-level> --out <lock>",
        "#",
        "# Resolution inputs:",
        f"#   requirements : {', '.join(requirement_specs)}",
        f"#   python       : {inputs['python']} ({inputs['implementation']})",
        f"#   platform     : {inputs['platform']} {inputs['machine']}",
        f"#   pip          : {inputs['pip']}",
        "#",
        "# Install with no index access, from a wheelhouse holding these artifacts:",
        f"#   pip install --require-hashes --no-index --find-links <wheelhouse> -r {inputs['lock_name']}",
        "#",
    ]
    if inputs.get("consumer"):
        for line in inputs["consumer"]:
            lines.append(f"# {line}")
        lines.append("#")
    lines.append(REQUIRE_HASHES)
    lines.append("")
    by_name = {canonical_name(item["metadata"]["name"]): item for item in installs}
    for key in sorted(by_name):
        item = by_name[key]
        name = item["metadata"]["name"]
        version = item["metadata"]["version"]
        tuples = artifacts.get(key, ())
        if not tuples:
            raise LockError(f"no artifacts recorded for {name}=={version}")
        hashes = sorted({artifact.sha256 for artifact in tuples})
        entries = [f"{HASH_PREFIX}{digest}" for digest in hashes]
        body = f"{name}=={version} " + " \\\n    ".join(entries)
        lines.append(body)
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def generate(
    requirements: Sequence[str],
    out: Path,
    wheelhouse: Path,
    python: str,
    consumer: Sequence[str] = (),
    sdist_timeout: int | None = 60,
) -> tuple[str, int]:
    specs = list(dict.fromkeys(requirements))
    wheelhouse.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hetu-lock-") as tmp:
        installs = resolve(python, specs, Path(tmp))
    artifacts = download_artifacts(python, installs, wheelhouse, sdist_timeout)
    inputs = {
        "python": _python_version(python),
        "implementation": platform.python_implementation(),
        "platform": sys.platform,
        "machine": platform.machine(),
        "pip": _pip_version(python),
        "lock_name": out.name,
        "consumer": list(consumer),
    }
    text = render_lock(specs, installs, artifacts, inputs)
    problems = check_lock_text(text, source=str(out))
    if problems:
        raise LockError("generated lock is not self-consistent:\n" + "\n".join(problems))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return text, len(installs)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Generate or lint a fully pinned, hash-checked requirements lock.",
        epilog=(
            "exit codes: 0 lock written or lock clean, 1 lock invalid, "
            "2 usage error, 3 resolution/download failure"
        ),
    )
    parser.add_argument(
        "--requirements",
        action="append",
        default=[],
        metavar="SPEC",
        help="top-level requirement to resolve (repeatable), e.g. blake3==1.0.11",
    )
    parser.add_argument("--out", type=Path, help="lock file to write")
    parser.add_argument(
        "--wheelhouse",
        type=Path,
        help="artifact directory (default: <out>.wheelhouse)",
    )
    parser.add_argument(
        "--python",
        default=sys.executable,
        help="interpreter whose tags and platform define the resolution",
    )
    parser.add_argument(
        "--consumer",
        action="append",
        default=[],
        metavar="TEXT",
        help="header note naming who installs this lock (repeatable)",
    )
    parser.add_argument(
        "--no-sdists",
        action="store_true",
        help="record wheel hashes only",
    )
    parser.add_argument(
        "--sdist-timeout",
        type=int,
        default=60,
        help="seconds allowed per sdist fetch (default: 60)",
    )
    parser.add_argument("--check", type=Path, help="lint an existing lock and exit")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.check is not None:
        problems = check_lock_file(args.check)
        for problem in problems:
            print(problem, file=sys.stderr)
        if problems:
            print(f"{args.check}: {len(problems)} problem(s)", file=sys.stderr)
            return 1
        count = len(parse_lock_file(args.check).requirements)
        print(f"{args.check}: {count} pinned requirements, hashes complete")
        return 0
    if not args.requirements or args.out is None:
        parser.error("--requirements and --out are required unless --check is given")
    wheelhouse = args.wheelhouse or args.out.with_name(args.out.name + ".wheelhouse")
    try:
        text, count = generate(
            requirements=args.requirements,
            out=args.out,
            wheelhouse=wheelhouse,
            python=args.python,
            consumer=args.consumer,
            sdist_timeout=None if args.no_sdists else args.sdist_timeout,
        )
    except LockError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    hash_count = sum(line.count(HASH_PREFIX) for line in text.splitlines())
    print(f"{args.out}: {count} pinned requirements, {hash_count} sha256 hashes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
