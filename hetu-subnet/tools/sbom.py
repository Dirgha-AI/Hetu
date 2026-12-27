#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM for a Dirgha Witness hash-pinned requirements lock.

The SBOM describes exactly the distribution set the lock pins: one component
per ``name==version`` entry, its purl, every recorded sha256, and a dependency
graph rooted at the ``dirgha-witness`` application.  Ordering is deterministic, so
two runs over the same lock produce byte-identical JSON.

Library use::

    from tools.sbom import build_sbom
    document = build_sbom("requirements.txt")
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.lock_requirements import (  # noqa: E402
    LockError,
    LockedRequirement,
    canonical_name,
    parse_requirements_file,
)

BOM_FORMAT = "CycloneDX"
SPEC_VERSION = "1.5"
TOOL_NAME = "dirgha-witness-sbom"
TOOL_VERSION = "1.0.0"
APPLICATION_NAME = "dirgha-witness"
APPLICATION_VERSION = "0.1.0"
ROOT_REF = f"pkg:pypi/{APPLICATION_NAME}@{APPLICATION_VERSION}"
SERIAL_NAMESPACE = uuid.UUID("6f6c1d68-2d5a-5b0f-9d7e-2a4c8e1b3f57")


def _purl(requirement: LockedRequirement) -> str:
    return f"pkg:pypi/{canonical_name(requirement.name)}@{requirement.version}"


def _component(requirement: LockedRequirement) -> dict[str, Any]:
    ref = _purl(requirement)
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": ref,
        "name": requirement.name,
        "version": requirement.version,
        "purl": ref,
    }
    if requirement.hashes:
        component["hashes"] = [
            {"alg": "SHA-256", "content": digest} for digest in sorted(requirement.hashes)
        ]
    return component


def _serial_number(requirements: Sequence[LockedRequirement]) -> str:
    seed = "|".join(
        f"{_purl(requirement)}:{','.join(sorted(requirement.hashes))}"
        for requirement in requirements
    )
    return f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, seed)}"


def build_sbom(requirements_path: str | Path) -> dict[str, Any]:
    requirements = sorted(
        parse_requirements_file(requirements_path).values(),
        key=lambda requirement: _purl(requirement),
    )
    components = [_component(requirement) for requirement in requirements]
    refs = [component["bom-ref"] for component in components]
    dependencies: list[dict[str, Any]] = [
        {"ref": ROOT_REF, "dependsOn": list(refs)}
    ]
    dependencies.extend({"ref": ref, "dependsOn": []} for ref in refs)
    return {
        "bomFormat": BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "serialNumber": _serial_number(requirements),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": ROOT_REF,
                "name": APPLICATION_NAME,
                "version": APPLICATION_VERSION,
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


def render_sbom(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbom.py",
        description="Emit a deterministic CycloneDX 1.5 SBOM for a requirements lock.",
        epilog="exit codes: 0 SBOM written, 2 unreadable or invalid requirements file",
    )
    parser.add_argument(
        "--requirements",
        type=Path,
        required=True,
        help="hash-pinned requirements file to describe",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="output path (default: stdout)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        document = build_sbom(args.requirements)
    except (LockError, OSError, ValueError) as exc:
        print(f"sbom: {exc}", file=sys.stderr)
        return 2
    payload = render_sbom(document)
    if args.out is None:
        sys.stdout.write(payload)
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(payload, encoding="utf-8")
    print(f"{args.out}: {len(document['components'])} components", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
