#!/usr/bin/env python3
"""Tests for the ``dirgha-witness monitor`` CLI verb, its exit contract and state.

All fixtures are built in-process (see ``tests/test_monitor.py``): no
network, no chain, no wall clock -- every run passes ``--now``.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitor import cli as cli_mod  # noqa: E402
from monitor.state import STATE_SCHEMA, AuditState, StateError  # noqa: E402
from tests.test_monitor import (  # noqa: E402
    KEY,
    NOW,
    _chain,
    _head,
    _pubkey,
    _rewritten_chain,
    _verdict_map,
    _verdicts,
    _write_view,
)


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_mod.main(argv)
    return code, out.getvalue(), err.getvalue()


def _logging(tmp: Path, heads, verdicts, name: str = "log") -> Path:
    directory = tmp / name
    _write_view(directory, heads, verdicts)
    return directory


class TestMonitorCli(unittest.TestCase):
    def test_clean_sequence_advances_state(self):
        heads = _chain((4, 5, 6))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads[:1], _verdict_map(heads[:1], (4,)))
            state = tmp / "state.json"
            code, out, _ = _run(
                ["--log", str(directory), "--state", str(state), "--once", "--now", str(NOW)]
            )
            self.assertEqual(code, 0)
            self.assertIn("state=ok", out)
            stored = AuditState.load(state)
            self.assertEqual(stored.roots_by_size["4"]["root_hex"], heads[0]["root_hex"])

            _write_view(directory, heads, _verdict_map(heads))
            code, _, _ = _run(
                ["--log", str(directory), "--state", str(state), "--once", "--now", str(NOW)]
            )
            self.assertEqual(code, 0)
            stored = AuditState.load(state)
            self.assertEqual(stored.observations["log"]["tree_size"], 6)

    def test_split_same_size_between_runs_exits_one(self):
        heads = _chain((4,))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads, _verdict_map(heads, (4,)))
            state = tmp / "state.json"
            argv = ["--log", str(directory), "--state", str(state), "--once", "--now", str(NOW)]
            self.assertEqual(_run(argv)[0], 0)

            other = _head(7, _verdicts(4, salt="other"), None, issued_at=NOW - 300)
            _write_view(directory, [other], {7: _verdicts(4, salt="other")})
            code, out, _ = _run(argv + ["--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["state"], "split")
            codes = [finding["code"] for finding in report["findings"]]
            self.assertIn("SPLIT_SAME_SIZE", codes)

    def test_rollback_exits_one(self):
        grown = _chain((6,))
        shrunk = _chain((2,))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, grown, _verdict_map(grown, (6,)))
            state = tmp / "state.json"
            argv = ["--log", str(directory), "--state", str(state), "--once", "--now", str(NOW)]
            self.assertEqual(_run(argv)[0], 0)

            _write_view(directory, shrunk, _verdict_map(shrunk, (2,)))
            code, out, _ = _run(argv + ["--json"])
            self.assertEqual(code, 1)
            codes = [finding["code"] for finding in json.loads(out)["findings"]]
            self.assertIn("ROLLBACK", codes)

    def test_consistency_proof_failure_exits_one(self):
        heads, verdicts = _rewritten_chain()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads, verdicts)
            code, out, _ = _run(
                [
                    "--log",
                    str(directory),
                    "--state",
                    str(tmp / "s.json"),
                    "--once",
                    "--json",
                    "--now",
                    str(NOW),
                ]
            )
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["state"], "split")
            self.assertIn("INCONSISTENT_HISTORY", [f["code"] for f in report["findings"]])

    def test_clean_exit_zero_with_pinned_signer(self):
        heads = _chain()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads, _verdict_map(heads))
            code, _, _ = _run(
                [
                    "--log",
                    str(directory),
                    "--state",
                    str(tmp / "s.json"),
                    "--once",
                    "--now",
                    str(NOW),
                    "--head-key",
                    _pubkey(KEY),
                ]
            )
            self.assertEqual(code, 0)

    def test_missing_log_is_error_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = _run(
                ["--log", str(Path(tmp) / "absent"), "--state", str(Path(tmp) / "s.json"), "--once"]
            )
            self.assertEqual(code, 2)
            self.assertIn("cannot load log", err)


class TestMonitorState(unittest.TestCase):
    def _state(self, tmp: Path) -> AuditState:
        return AuditState.load(tmp / "state.json", log="/log")

    def test_corrupt_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            path = tmp / "state.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(StateError):
                AuditState.load(path, log="/log")

    def test_wrong_schema_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            path = tmp / "state.json"
            path.write_text(json.dumps({"schema": "other/1", "log": "/log"}), encoding="utf-8")
            with self.assertRaises(StateError):
                AuditState.load(path, log="/log")

    def test_state_belongs_to_another_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            path = tmp / "state.json"
            path.write_text(
                json.dumps(
                    {
                        "schema": STATE_SCHEMA,
                        "log": "/one",
                        "observations": {},
                        "roots_by_size": {},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(StateError):
                AuditState.load(path, log="/two")

    def test_corrupt_state_exits_two(self):
        heads = _chain()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads, _verdict_map(heads))
            state = tmp / "state.json"
            state.write_text("[]", encoding="utf-8")
            code, _, err = _run(
                ["--log", str(directory), "--state", str(state), "--once", "--now", str(NOW)]
            )
            self.assertEqual(code, 2)
            self.assertIn("corrupt", err)

    def test_save_is_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            state = AuditState(log="/log", path=tmp / "state.json")
            state.observations["a"] = {
                "epoch": 7,
                "tree_size": 4,
                "root_hex": "ab" * 32,
                "head_digest": "cd" * 32,
                "observed_at": 10,
            }
            state.roots_by_size["4"] = {"root_hex": "ab" * 32, "mirror": "a", "epoch": 7}
            state.save()
            loaded = AuditState.load(state.path, log="/log")
            self.assertEqual(loaded.observations, state.observations)


class TestMonitorCliContract(unittest.TestCase):
    def test_once_and_interval_are_exclusive(self):
        with self.assertRaises(SystemExit) as raised:
            cli_mod.main(["--log", "/tmp/x", "--once", "--interval", "5"])
        self.assertEqual(raised.exception.code, 2)

    def test_one_of_once_or_interval_is_required(self):
        with self.assertRaises(SystemExit) as raised:
            cli_mod.main(["--log", "/tmp/x"])
        self.assertEqual(raised.exception.code, 2)

    def test_interval_cycles_run_to_completion(self):
        heads = _chain()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads, _verdict_map(heads))
            code, out, _ = _run(
                [
                    "--log",
                    str(directory),
                    "--state",
                    str(tmp / "s.json"),
                    "--interval",
                    "0",
                    "--cycles",
                    "2",
                    "--json",
                    "--now",
                    str(NOW),
                ]
            )
            self.assertEqual(code, 0)
            records = [json.loads(line) for line in out.splitlines() if line.strip()]
            self.assertEqual(len(records), 2)
            self.assertTrue(all(record["exit_code"] == 0 for record in records))

    def test_json_report_shape(self):
        heads = _chain()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            directory = _logging(tmp, heads, _verdict_map(heads))
            code, out, _ = _run(
                [
                    "--log",
                    str(directory),
                    "--state",
                    str(tmp / "s.json"),
                    "--once",
                    "--json",
                    "--now",
                    str(NOW),
                ]
            )
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["schema"], cli_mod.REPORT_SCHEMA)
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["audits"][0]["state"], "ok")

    def test_cross_mirror_split_exits_one(self):
        heads = _chain((4,))
        other = _head(7, _verdicts(4, salt="other"), None, issued_at=NOW - 300)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            first = _logging(tmp, heads, _verdict_map(heads, (4,)), name="a")
            second = _logging(tmp, [other], {7: _verdicts(4, salt="other")}, name="b")
            code, out, _ = _run(
                [
                    "--log",
                    str(first),
                    "--mirror",
                    "b=%s" % second,
                    "--state",
                    str(tmp / "s.json"),
                    "--once",
                    "--json",
                    "--now",
                    str(NOW),
                ]
            )
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertTrue(report["split"]["split"])
            self.assertNotEqual(report["split"]["agreed_root_hex"], heads[0]["root_hex"])


if __name__ == "__main__":
    unittest.main()
