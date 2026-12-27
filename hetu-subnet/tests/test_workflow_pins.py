"""GitHub Actions supply-chain pins: every uses: is a full commit SHA."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([A-Za-z0-9_./-]+)")
SHA = re.compile(r"^[0-9a-f]{40}$")


def workflow_files():
    files = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    files += sorted((ROOT / ".github" / "actions").glob("*/action.yml"))
    return files


class TestWorkflowPins(unittest.TestCase):
    def test_every_action_is_pinned_to_a_full_commit_sha(self):
        unpinned = []
        for path in workflow_files():
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                match = USES.match(line)
                if match and not SHA.match(match.group(2)):
                    unpinned.append(f"{path.relative_to(ROOT)}:{lineno}: {match.group(0).strip()}")
        self.assertEqual(unpinned, [])


if __name__ == "__main__":
    unittest.main()
