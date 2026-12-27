#!/usr/bin/env python3
"""Small persisted audit state for the ``dirgha-witness monitor`` CLI verb.

A single monitor run can only compare the logs it is handed. A monitor that
runs on a schedule remembers what it saw last time, which is what lets it
catch equivocation that never appears inside one snapshot:

* **rollback** -- the log's tree size is smaller than the last observed size;
* **split at a size** -- a *different* Merkle root for a tree size already
  observed, on this mirror or any other mirror checked by the same state;
* **epoch rollback** -- the newest epoch is older than the last observed one.

The state is a small JSON document:

    {
      "schema": "hetu-monitor-state/1",
      "log": "/abs/path/to/log",
      "observations": {"<mirror>": {"epoch": .., "tree_size": ..,
                       "root_hex": "..", "head_digest": "..", "observed_at": ..}},
      "roots_by_size": {"<tree_size>": {"root_hex": "..", "mirror": "..", "epoch": ..}}
    }

It is deliberately fail-closed: a state file that is unreadable, malformed,
of another schema, or attached to another log raises :class:`StateError`
rather than being silently replaced. Writes are atomic (temporary file plus
``os.replace``) so a crash never leaves a half-written state.

The first root seen for a tree size wins. That is what makes a fork
*sticky*: once two roots have been observed at one size the state keeps the
first and reports the contradiction on every later run, because a signed
equivocation is not healed by later agreement. Callers that accept a
deliberate re-genesis can delete the state file.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.head import HeadError, head_digest  # noqa: E402

from monitor.view import Finding, View, head_summary  # noqa: E402

STATE_SCHEMA = "hetu-monitor-state/1"


class StateError(ValueError):
    """The persisted monitor state cannot be trusted."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class AuditState:
    """What the monitor remembers between runs for one log."""

    log: str = ""
    observations: dict[str, dict] = field(default_factory=dict)
    roots_by_size: dict[str, dict] = field(default_factory=dict)
    path: Path | None = None

    # -- persistence -----------------------------------------------------

    @classmethod
    def load(cls, path: Path | str, log: str | None = None) -> "AuditState":
        """Load and validate the state; a missing file is an empty state."""
        path = Path(path)
        if not path.exists():
            return cls(log=log or "", path=path)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            raise StateError("cannot read state %s: %s" % (path, exc)) from exc
        except json.JSONDecodeError as exc:
            raise StateError("state %s is not JSON: %s" % (path, exc)) from exc
        if not isinstance(raw, Mapping):
            raise StateError("state %s is not a JSON object" % path)
        schema = raw.get("schema")
        if schema != STATE_SCHEMA:
            raise StateError(
                "state %s has schema %r, expected %r" % (path, schema, STATE_SCHEMA)
            )
        stored_log = raw.get("log")
        if not isinstance(stored_log, str) or not stored_log:
            raise StateError("state %s has no log path" % path)
        if log is not None and stored_log != log:
            raise StateError(
                "state %s belongs to log %s, not %s (refusing to mix logs)"
                % (path, stored_log, log)
            )

        observations: dict[str, dict] = {}
        raw_observations = raw.get("observations")
        if not isinstance(raw_observations, Mapping):
            raise StateError("state %s: observations must be an object" % path)
        for mirror, entry in raw_observations.items():
            if not isinstance(mirror, str) or not isinstance(entry, Mapping):
                raise StateError("state %s: bad observation entry %r" % (path, mirror))
            epoch = entry.get("epoch")
            size = entry.get("tree_size")
            root = entry.get("root_hex")
            digest = entry.get("head_digest")
            observed_at = entry.get("observed_at")
            if not (_is_int(epoch) and epoch >= 0):
                raise StateError("state %s: %s has a bad epoch" % (path, mirror))
            if not (_is_int(size) and size >= 0):
                raise StateError("state %s: %s has a bad tree_size" % (path, mirror))
            if not (isinstance(root, str) and root):
                raise StateError("state %s: %s has a bad root_hex" % (path, mirror))
            if not (isinstance(digest, str) and digest):
                raise StateError("state %s: %s has a bad head_digest" % (path, mirror))
            if not (_is_int(observed_at) and observed_at >= 0):
                raise StateError("state %s: %s has a bad observed_at" % (path, mirror))
            observations[mirror] = {
                "epoch": epoch,
                "tree_size": size,
                "root_hex": root.lower(),
                "head_digest": digest,
                "observed_at": observed_at,
            }

        roots_by_size: dict[str, dict] = {}
        raw_roots = raw.get("roots_by_size")
        if not isinstance(raw_roots, Mapping):
            raise StateError("state %s: roots_by_size must be an object" % path)
        for key, entry in raw_roots.items():
            try:
                size = int(key)
            except (TypeError, ValueError) as exc:
                raise StateError("state %s: root key %r is not a size" % (path, key)) from exc
            if size < 0 or str(size) != str(key):
                raise StateError("state %s: root key %r is not a canonical size" % (path, key))
            if not isinstance(entry, Mapping):
                raise StateError("state %s: root entry %r must be an object" % (path, key))
            root = entry.get("root_hex")
            mirror = entry.get("mirror")
            epoch = entry.get("epoch")
            if not (isinstance(root, str) and root):
                raise StateError("state %s: root entry %r has no root_hex" % (path, key))
            if not (_is_int(epoch) and epoch >= 0):
                raise StateError("state %s: root entry %r has a bad epoch" % (path, key))
            if not (isinstance(mirror, str) and mirror):
                raise StateError("state %s: root entry %r has no mirror" % (path, key))
            roots_by_size[key] = {
                "root_hex": root.lower(),
                "mirror": mirror,
                "epoch": epoch,
            }

        return cls(
            log=stored_log,
            observations=observations,
            roots_by_size=roots_by_size,
            path=path,
        )

    def save(self, path: Path | str | None = None) -> None:
        """Atomically write the state (directory must already exist)."""
        target = Path(path) if path is not None else self.path
        if target is None:
            raise StateError("no state path set")
        body = {
            "schema": STATE_SCHEMA,
            "log": self.log,
            "observations": self.observations,
            "roots_by_size": self.roots_by_size,
        }
        text = json.dumps(body, indent=2, sort_keys=True) + "\n"
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=str(target.parent), delete=False
            ) as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
                temporary = Path(handle.name)
            os.replace(temporary, target)
        except OSError as exc:
            raise StateError("cannot write state %s: %s" % (target, exc)) from exc

    # -- observations ----------------------------------------------------

    def observe(self, view: View, now: int) -> list[Finding]:
        """Compare a view's tip with the remembered tip, then remember it.

        Returns findings; a rollback or a same-size root contradiction is
        ``split`` severity and the remembered tip is *not* advanced, so the
        contradiction survives a restart.
        """
        head = view.latest_head()
        if head is None:
            return []
        size = head.get("tree_size")
        root = head.get("root_hex")
        epoch = head.get("epoch")
        if not (_is_int(size) and _is_int(epoch) and isinstance(root, str)):
            return []
        root = root.lower()
        try:
            digest = head_digest(head)
        except HeadError:
            return []

        findings: list[Finding] = []
        previous = self.observations.get(view.name)
        if previous is not None:
            if size < previous["tree_size"]:
                findings.append(
                    Finding(
                        "ROLLBACK",
                        "split",
                        "%s: tree size fell from %d (epoch %d) to %d (epoch %d)"
                        % (
                            view.name,
                            previous["tree_size"],
                            previous["epoch"],
                            size,
                            epoch,
                        ),
                        epoch,
                        {
                            "mirror": view.name,
                            "previous_tree_size": previous["tree_size"],
                            "previous_root_hex": previous["root_hex"],
                            "tree_size": size,
                            "root_hex": root,
                            "head": dict(head),
                        },
                    )
                )
            elif size == previous["tree_size"] and root != previous["root_hex"]:
                findings.append(
                    Finding(
                        "SPLIT_SAME_SIZE",
                        "split",
                        "%s: tree size %d has two roots (%s then %s)"
                        % (view.name, size, previous["root_hex"][:16], root[:16]),
                        epoch,
                        {
                            "mirror": view.name,
                            "tree_size": size,
                            "roots": [previous["root_hex"], root],
                            "previous_head_digest": previous["head_digest"],
                            "previous_head": head_summary(head, view.name),
                        },
                    )
                )
            if epoch < previous["epoch"]:
                findings.append(
                    Finding(
                        "EPOCH_ROLLBACK",
                        "degraded",
                        "%s: newest epoch fell from %d to %d"
                        % (view.name, previous["epoch"], epoch),
                        epoch,
                    )
                )

        known = self.roots_by_size.get(str(size))
        if known is not None and known["root_hex"] != root:
            findings.append(
                Finding(
                    "SPLIT_SAME_SIZE",
                    "split",
                    "tree size %d: %s serves root %s, %s already served %s"
                    % (
                        size,
                        view.name,
                        root[:16],
                        known["mirror"],
                        known["root_hex"][:16],
                    ),
                    epoch,
                    {
                        "tree_size": size,
                        "mirror": view.name,
                        "observed_root_hex": root,
                        "first_mirror": known["mirror"],
                        "first_root_hex": known["root_hex"],
                        "first_epoch": known["epoch"],
                    },
                )
            )

        if any(finding.severity == "split" for finding in findings):
            # Fail closed: keep the first-seen tip so the fork is still
            # reported on the next run instead of being silently accepted.
            return findings

        self.observations[view.name] = {
            "epoch": epoch,
            "tree_size": size,
            "root_hex": root,
            "head_digest": digest,
            "observed_at": now,
        }
        self.roots_by_size.setdefault(
            str(size), {"root_hex": root, "mirror": view.name, "epoch": epoch}
        )
        return findings

    def observe_all(self, views: Sequence[View], now: int) -> list[Finding]:
        findings: list[Finding] = []
        for view in views:
            findings.extend(self.observe(view, now))
        return findings

    def to_dict(self) -> dict:
        return {
            "schema": STATE_SCHEMA,
            "log": self.log,
            "observations": self.observations,
            "roots_by_size": self.roots_by_size,
        }
