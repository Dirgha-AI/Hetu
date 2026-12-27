#!/usr/bin/env python3
"""Entrypoint inside the pinned container: read the scenario, emit the replay JSON.

Deliberately dependency-light and print-only: the container run's entire
output is the replay report, so the host-side runner can hash and bind it.
"""

import json
import sys
from pathlib import Path

ROOT = Path("/dirgha-witness")
sys.path.insert(0, str(ROOT))

from verifier.verify_witness import replay_trace  # noqa: E402


def main() -> int:
    scenario = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    report = replay_trace(list(scenario["trace"]), scenario["manifest"])
    json.dump(report.as_dict(), sys.stdout, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
