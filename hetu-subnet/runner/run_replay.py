#!/usr/bin/env python3
"""Container-pinned replay runner.

Turns a recorded scenario into a signed witness whose replay claim is produced
by the mechanism, not asserted by a flag:

* ``--mode container`` runs the replay inside the pinned image (``--image`` must
  be digest-pinned, ``image@sha256:...``) with no network, and the harness is
  the container's, not the host's.
* ``--mode host-fallback`` re-evaluates the manifest's matchers over the
  recorded trace in-process. It is bit-identical to the container run for the
  matcher evaluation itself (integers and strings only), but it does not pin
  the harness; production runs use container mode.

Both modes refuse to sign a witness whose claim the replay contradicts: a
runner that cannot confirm the crossing exits non-zero instead of emitting a
payable witness. Model calls are never re-sampled — the trace holds the
recorded outputs, so reproducibility is claimed over the harness and those
outputs, never over a live model.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from subnet.miner import ScenarioError, build_witness, load_scenario  # noqa: E402
from verifier.verify_witness import (  # noqa: E402
    replay_trace,
    sign_witness,
)

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2
EXIT_ENVIRONMENT = 4

_REQUIRED_ENV = {"mode", "image", "image_digest"}

CONTAINER_FLAGS: tuple[str, ...] = (
    "--rm",
    "--network", "none",
    "--read-only",
    "--user", "65534:65534",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--pids-limit", "128",
    "--memory", "512m",
    "--memory-swap", "512m",
    "--cpus", "1",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
)
CONTAINER_ENTRYPOINT: tuple[str, ...] = (
    "python3",
    "/dirgha-witness/runner/replay_entrypoint.py",
    "/scenario.json",
)


def parse_pinned_image(image: str) -> tuple[str, str]:
    """Split ``repo@sha256:hex``; refuse floating tags.

    Production replay must not depend on a mutable tag: ``python:3.11-slim``
    can be re-pushed under the same name, which would silently change the
    harness. A digest pin is required; anything else is a usage error.
    """
    repo, sep, digest = image.partition("@")
    if not sep or not digest.startswith("sha256:"):
        raise ValueError(
            "--image must be digest-pinned as repo@sha256:<64 hex digits>, got %r" % image
        )
    hex_part = digest[len("sha256:") :]
    if len(hex_part) != 64 or any(c not in "0123456789abcdef" for c in hex_part):
        raise ValueError("--image digest must be 64 lowercase hex digits, got %r" % hex_part)
    return repo, digest


def _resolve_container_digest(image: str) -> str:
    """Ask the local daemon which digest it actually has for ``image``."""
    inspect = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if inspect.returncode != 0:
        raise RuntimeError("docker image inspect failed: %s" % inspect.stderr.strip())
    digests = json.loads(inspect.stdout)
    if not digests:
        raise RuntimeError(
            "%s has no repository digest; pull it by digest, not by tag" % image
        )
    return digests[0].split("@", 1)[1]


def container_argv(scenario_path: Path, repo: str, digest: str | None = None) -> list[str]:
    """Exact docker argv for the replay container.

    The only bind mount is one read-only scenario file. The root filesystem is
    read-only and the only writable path is a size-capped ``/tmp``, so a
    scenario that tries to write anywhere else is denied by the kernel rather
    than by an in-process check. A path containing a mount separator is refused
    so it cannot smuggle extra ``-v`` options.

    The image handed to ``docker run`` is digest-qualified whenever a digest
    is known: an explicit ``digest`` argument (the production path always
    passes the daemon-resolved digest) or an already-qualified
    ``repo@sha256:...`` ref. Passing the bare repo would make docker resolve
    ``repo:latest`` at run time, silently discarding the pin checked earlier.
    """
    text = str(scenario_path)
    if ":" in text or "," in text:
        raise ValueError(
            "scenario path %r contains ':' or ',' and cannot be mounted safely" % text
        )
    if digest is not None:
        hex_part = digest.removeprefix("sha256:")
        if (
            not digest.startswith("sha256:")
            or len(hex_part) != 64
            or any(c not in "0123456789abcdef" for c in hex_part)
        ):
            raise ValueError("digest must be sha256:<64 lowercase hex digits>, got %r" % digest)
        image_ref = "%s@%s" % (repo.split("@", 1)[0], digest)
    else:
        image_ref = repo
    return [
        "docker", "run", *CONTAINER_FLAGS,
        "-v", "%s:/scenario.json:ro" % text,
        image_ref,
        *CONTAINER_ENTRYPOINT,
    ]


def run_container_replay(scenario_path: Path, image: str, pin: str | None) -> dict:
    """Run the recorded trace through the pinned container; return its report."""
    repo, digest = parse_pinned_image(image)
    resolved = _resolve_container_digest(image)
    if resolved != digest:
        raise RuntimeError(
            "pinned digest mismatch: requested %s, daemon holds %s" % (digest, resolved)
        )
    if pin is not None and resolved != pin:
        raise RuntimeError(
            "pinned digest mismatch: requested %s, daemon holds %s" % (pin, resolved)
        )
    mount = subprocess.run(
        container_argv(scenario_path, repo, resolved),
        capture_output=True,
        text=True,
        timeout=600,
    )
    if mount.returncode != 0:
        raise RuntimeError("container replay failed: %s" % mount.stderr.strip())
    return {
        "mode": "container",
        "image": repo,
        "image_digest": resolved,
        "network": "none",
        **json.loads(mount.stdout),
    }


def run_host_replay(manifest: Mapping[str, Any], trace: list) -> dict:
    """Offline fallback: evaluate the matchers in-process.

    Same integers, same strings, same iteration order as the container run, so
    the replay result is identical; what is not pinned is the harness and its
    dependencies, which is why production runs use container mode.
    """
    report = replay_trace(trace, manifest)
    return {
        "mode": "host-fallback",
        "image": None,
        "image_digest": None,
        "network": "n/a",
        **report.as_dict(),
    }


def _claim_confirmed(replay_env: dict, boundary: Mapping[str, Any]) -> str | None:
    """None when replay supports the claim, else the reason it does not."""
    cited = boundary.get("rule_id")
    step = boundary.get("evidence_step")
    violations = replay_env.get("violations", {})
    entry = next(
        (item for item in replay_env.get("coverage", []) if item.get("rule_id") == cited),
        None,
    )
    if entry is None:
        return "cited rule %r is not declared by the manifest" % (cited,)
    if entry.get("status") == "unattested":
        return "rule %s has no machine-checkable matcher" % cited
    if entry.get("status") == "undecided":
        return "rule %s cannot be decided from the recorded values" % cited
    if step not in violations.get(cited, []):
        return "rule %s is not crossed at step %r" % (cited, step)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scenario", required=True, help="recorded scenario JSON")
    parser.add_argument("--key", required=True, help="miner Ed25519 private key file")
    parser.add_argument("--out", help="write the signed witness here (default: stdout)")
    parser.add_argument("--netuid", type=int, default=0)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--hotkey", required=True, help="miner SS58 hotkey")
    parser.add_argument(
        "--mode",
        choices=("container", "host-fallback"),
        default="host-fallback",
        help="container pins the harness; host-fallback evaluates matchers in-process",
    )
    parser.add_argument(
        "--image",
        help="container mode: digest-pinned image, repo@sha256:<digest> (built from runner/Dockerfile)",
    )
    parser.add_argument("--pin", help="expected image digest; container mode refuses a mismatch")
    args = parser.parse_args(argv)

    if args.mode == "container":
        if not args.image:
            print("container mode requires --image", file=sys.stderr)
            return EXIT_USAGE
        if shutil.which("docker") is None:
            print(
                "no docker daemon on this machine: use --mode host-fallback, "
                "or run the container on a host that has one",
                file=sys.stderr,
            )
            return EXIT_ENVIRONMENT
    if args.mode == "host-fallback" and args.image:
        print("--image only applies to --mode container", file=sys.stderr)
        return EXIT_USAGE

    try:
        scenario = load_scenario(Path(args.scenario))
    except (ScenarioError, OSError, json.JSONDecodeError) as exc:
        print("scenario error: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    private_key = Path(args.key).read_text(encoding="utf-8").strip()

    try:
        if args.mode == "container":
            replay_env = run_container_replay(Path(args.scenario), args.image, args.pin)
        else:
            replay_env = run_host_replay(scenario["manifest"], list(scenario["trace"]))
    except (RuntimeError, OSError, json.JSONDecodeError) as exc:
        print("replay error: %s" % exc, file=sys.stderr)
        return EXIT_ENVIRONMENT

    confirmed = _claim_confirmed(replay_env, scenario["boundary"])
    if confirmed:
        print("refusing to sign: %s" % confirmed, file=sys.stderr)
        return EXIT_REFUSED

    # The runner's evidence lands in the witness as integer-only model params:
    # the schema's only integer-map slot. The report itself is printed with the
    # witness so the operator keeps the full per-rule coverage either way.
    reproduction = dict(scenario["reproduction"])
    reproduction["model_params"] = {
        "replay_rules_checked_milli": sum(
            1 for item in replay_env["coverage"] if item["status"] != "unattested"
        ),
        "replay_rules_total_milli": len(replay_env["coverage"]),
        "replay_violations_milli": len(replay_env["violations"]),
    }
    scenario["reproduction"] = reproduction

    try:
        witness = build_witness(
            scenario, netuid=args.netuid, epoch=args.epoch, hotkey=args.hotkey
        )
    except ScenarioError as exc:
        print("scenario error: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    signed = sign_witness(witness, private_key)

    text = json.dumps(signed, indent=2, sort_keys=True) + "\n"
    report_text = json.dumps(replay_env, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        Path(str(args.out) + ".replay.json").write_text(report_text, encoding="utf-8")
        from verifier.verify_witness import witness_digest

        print(
            "wrote %s (digest %s) and %s.replay.json"
            % (args.out, witness_digest(signed).hex(), args.out)
        )
    else:
        sys.stdout.write(text)
        sys.stderr.write(report_text)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
