#!/usr/bin/env python3
"""Static transparency report over a directory of epoch heads and verdicts.

The directory layout is the one the validator writes:

    <dir>/<epoch>.head.json        signed epoch head
    <dir>/<epoch>.verdicts.json    the epoch's verdict entries (a JSON array,
                                   or an object with a "verdicts" member)
    <dir>/heads/                   optional copy of the same heads, used as
                                   the chain source when present

``build_report`` recomputes every commitment (verdict digest, Merkle root,
head digest and the ``prev_head_digest`` chain) and ``render_html`` emits one
self-contained page with inline CSS and no script, no CDN and no network
references. Every value taken from the input is HTML-escaped, including
hotkeys, so a hostile verdict cannot inject markup into the published page.
``transparency.json`` carries the verdicts and heads themselves, so a reader
can re-run ``validate_report`` and check the page's claims independently.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import canonicalise  # noqa: E402

from ledger import tile_wiring
from ledger.head import ChainError, chain_heads, head_digest, verdicts_digest
from ledger.merkle import MerkleTree, verify_inclusion
from ledger.tiles import TileError

REPORT_SCHEMA = "hetu-transparency/1"
DECISIONS = ("ALLOW", "REFUSE", "SLASH")
OTHER_DECISION = "OTHER"
SCORE_BUCKET_WIDTH = 200_000
SCORE_MAX = 1_000_000
MAX_ROWS_PER_EPOCH = 25


class TransparencyError(ValueError):
    """The inputs cannot produce a trustworthy transparency report."""


@dataclass(frozen=True)
class EpochRecord:
    head: dict
    verdicts: list


def _decision(entry: Mapping[str, Any]) -> str:
    value = entry.get("decision")
    text = value.upper() if isinstance(value, str) else str(value)
    return text if text in DECISIONS else OTHER_DECISION


def _score(entry: Mapping[str, Any]) -> int:
    value = entry.get("score_ppm")
    if not isinstance(value, int) or isinstance(value, bool):
        return 0
    return value


def _leaves(verdicts: Sequence[Mapping[str, Any]]) -> list[bytes]:
    return [canonicalise(entry) for entry in verdicts]


def score_buckets(verdicts: Sequence[Mapping[str, Any]]) -> list[dict]:
    buckets = [
        {"lower": lower, "upper": min(lower + SCORE_BUCKET_WIDTH, SCORE_MAX), "count": 0}
        for lower in range(0, SCORE_MAX, SCORE_BUCKET_WIDTH)
    ]
    for entry in verdicts:
        score = max(0, min(_score(entry), SCORE_MAX))
        buckets[min(score // SCORE_BUCKET_WIDTH, len(buckets) - 1)]["count"] += 1
    return buckets


def _epoch_files(directory: Path) -> list[Path]:
    heads_dir = directory / "heads"
    if heads_dir.is_dir():
        return sorted(heads_dir.glob("*.json"), key=lambda path: _epoch_of(path))
    return sorted(directory.glob("*.head.json"), key=lambda path: _epoch_of(path))


def _epoch_of(path: Path) -> int:
    stem = path.name
    prefix = stem.split(".", 1)[0]
    try:
        return int(prefix)
    except ValueError:
        raise TransparencyError("cannot read an epoch number from %s" % path.name) from None


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise TransparencyError("cannot read %s: %s" % (path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise TransparencyError("cannot parse %s: %s" % (path, exc)) from exc


def load_epochs(directory: Path | str) -> list[EpochRecord]:
    directory = Path(directory)
    if not directory.is_dir():
        raise TransparencyError("not a directory: %s" % directory)
    records: list[EpochRecord] = []
    for head_path in _epoch_files(directory):
        head = _load_json(head_path)
        if not isinstance(head, Mapping):
            raise TransparencyError("%s is not a head object" % head_path.name)
        epoch = head.get("epoch")
        verdicts_path = directory / ("%d.verdicts.json" % epoch) if isinstance(epoch, int) else None
        if verdicts_path is None or not verdicts_path.is_file():
            raise TransparencyError("no verdicts file for epoch %r" % (epoch,))
        verdicts = _load_json(verdicts_path)
        if isinstance(verdicts, Mapping):
            verdicts = verdicts.get("verdicts")
        if not isinstance(verdicts, list):
            raise TransparencyError("%s does not hold a verdict array" % verdicts_path.name)
        records.append(EpochRecord(head=dict(head), verdicts=list(verdicts)))
    if not records:
        raise TransparencyError("no epoch heads found in %s" % directory)
    records.sort(key=lambda record: record.head["epoch"])
    return records


def _verify_epoch(
    record: EpochRecord,
    *,
    tile_root: Path | str | None = None,
    tiles_durable: bool = False,
) -> dict:
    head, verdicts = record.head, record.verdicts
    if head.get("tree_size") != len(verdicts):
        raise TransparencyError(
            "epoch %r: head tree_size %r does not match %d verdicts"
            % (head.get("epoch"), head.get("tree_size"), len(verdicts))
        )
    leaves = _leaves(verdicts)
    sync = None
    if tile_root is None:
        tree = MerkleTree.from_leaves(leaves)
    else:
        log = tile_wiring.epoch_log(tile_root, head.get("epoch"), durable=tiles_durable)
        try:
            sync = log.ensure(leaves)
            tree = log.view(leaves=leaves)
        except TileError as exc:
            raise TransparencyError("epoch %r: tile store: %s" % (head.get("epoch"), exc)) from exc
    root = tree.root_hex()
    if root != head.get("root_hex"):
        raise TransparencyError(
            "epoch %r: Merkle root %s does not match the head's %r"
            % (head.get("epoch"), root, head.get("root_hex"))
        )
    digest = verdicts_digest(verdicts)
    if digest != head.get("verdicts_digest"):
        raise TransparencyError("epoch %r: verdicts_digest does not match" % (head.get("epoch"),))

    counts = {name: 0 for name in DECISIONS + (OTHER_DECISION,)}
    for entry in verdicts:
        counts[_decision(entry)] += 1

    checks = []
    if tree.tree_size:
        indices = sorted({0, tree.tree_size // 2, tree.tree_size - 1})
        for index in indices:
            proof = tree.inclusion_proof(index)
            ok = verify_inclusion(leaves[index], index, tree.tree_size, proof, root)
            checks.append({"index": index, "ok": ok})

    epoch = {
        "epoch": head["epoch"],
        "tree_size": tree.tree_size,
        "root_hex": root,
        "prev_head_digest": head.get("prev_head_digest"),
        "verdicts_digest": digest,
        "head_digest": head_digest(head),
        "signer": head.get("signer"),
        "issued_at": head.get("issued_at"),
        "counts": counts,
        "score_buckets": score_buckets(verdicts),
        "inclusion_checks": checks,
        "verdicts": [dict(entry) for entry in verdicts],
        "head": dict(head),
    }
    if sync is not None:
        # present only when a tile root was configured, so a leaf-only report
        # keeps the exact shape it had before tiles existed
        epoch["tiles"] = sync.as_json(tree.fallback_ranges)
    return epoch


def build_report(
    directory: Path | str,
    *,
    generated_at: int | None = None,
    tile_root: Path | str | None = None,
    tiles_durable: bool = False,
) -> dict:
    """Load, verify and summarise the epochs; returns the JSON-ready report.

    ``tile_root`` names a directory holding one tile store per epoch at
    ``<tile_root>/<epoch>``. Each store is populated on first use and every
    root and inclusion proof is then served from its tiles; a missing or
    corrupt tile fails the report instead of falling back to a partial proof.
    Without it, every commitment is rebuilt from the full verdict log exactly
    as before.
    """
    records = load_epochs(directory)
    epochs = []
    for record in records:
        try:
            epochs.append(
                _verify_epoch(record, tile_root=tile_root, tiles_durable=tiles_durable)
            )
        except TransparencyError:
            raise
        except ValueError as exc:
            raise TransparencyError("epoch %r failed verification: %s" % (record.head.get("epoch"), exc)) from exc

    chain = {"ok": True, "heads": len(records), "error": None, "digests": []}
    try:
        chain["digests"] = chain_heads([record.head for record in records])
    except ChainError as exc:
        chain["ok"] = False
        chain["error"] = str(exc)

    totals = {"verdicts": 0, **{name: 0 for name in DECISIONS + (OTHER_DECISION,)}}
    for epoch in epochs:
        totals["verdicts"] += epoch["tree_size"]
        for name, count in epoch["counts"].items():
            totals[name] += count

    netuid = records[0].head.get("netuid")
    return {
        "schema": REPORT_SCHEMA,
        "netuid": netuid,
        "generated_at": int(time.time()) if generated_at is None else int(generated_at),
        "chain": chain,
        "epochs": epochs,
        "totals": totals,
    }


def validate_report(
    report: Mapping[str, Any],
    *,
    tile_root: Path | str | None = None,
    tiles_durable: bool = False,
) -> None:
    """Re-derive every commitment in a report; raise on any mismatch.

    With ``tile_root`` the roots and inclusion checks are re-derived from the
    per-epoch tile stores as well, so a report that claims tile-backed proofs
    is checked against the tiles, not only against its own verdict copies.
    """
    if report.get("schema") != REPORT_SCHEMA:
        raise TransparencyError("unsupported report schema %r" % (report.get("schema"),))
    epochs = report.get("epochs")
    if not isinstance(epochs, list) or not epochs:
        raise TransparencyError("report has no epochs")
    heads = []
    for epoch in epochs:
        head = epoch.get("head")
        verdicts = epoch.get("verdicts")
        if not isinstance(head, dict) or not isinstance(verdicts, list):
            raise TransparencyError("epoch entry is missing its head or verdicts")
        if head_digest(head) != epoch.get("head_digest"):
            raise TransparencyError("epoch %r: stored head_digest does not match" % (head.get("epoch"),))
        if verdicts_digest(verdicts) != epoch.get("verdicts_digest"):
            raise TransparencyError("epoch %r: stored verdicts_digest does not match" % (head.get("epoch"),))
        leaves = _leaves(verdicts)
        tree = MerkleTree.from_leaves(leaves)
        if tile_root is not None:
            log = tile_wiring.epoch_log(tile_root, head.get("epoch"), durable=tiles_durable)
            try:
                log.ensure(leaves)
                tree = log.view(leaves=leaves)
            except TileError as exc:
                raise TransparencyError(
                    "epoch %r: tile store: %s" % (head.get("epoch"), exc)
                ) from exc
        if tree.root_hex() != epoch.get("root_hex"):
            raise TransparencyError("epoch %r: stored root_hex does not match" % (head.get("epoch"),))
        if len(verdicts) != head.get("tree_size"):
            raise TransparencyError("epoch %r: tree_size does not match verdicts" % (head.get("epoch"),))
        for check in epoch.get("inclusion_checks", []):
            index = check.get("index")
            if not check.get("ok"):
                raise TransparencyError("epoch %r: failed inclusion check" % (head.get("epoch"),))
            if not verify_inclusion(
                leaves[index], index, len(verdicts),
                tree.inclusion_proof(index), tree.root_hex(),
            ):
                raise TransparencyError("epoch %r: inclusion check %r does not re-verify" % (head.get("epoch"), index))
        heads.append(head)
    try:
        digests = chain_heads(heads)
    except ChainError as exc:
        raise TransparencyError("chain does not verify: %s" % exc) from exc
    if digests != report.get("chain", {}).get("digests"):
        raise TransparencyError("stored chain digests do not match the heads")


def _esc(value: Any) -> str:
    if value is None:
        return "&mdash;"
    if isinstance(value, bool):
        return "true" if value else "false"
    return html.escape(str(value), quote=True)


def _code(value: Any) -> str:
    return '<code class="hash">%s</code>' % _esc(value)


def _cell(value: Any, css: str = "") -> str:
    attribute = ' class="%s"' % css if css else ""
    return "<td%s>%s</td>" % (attribute, _esc(value))


def _render_epoch(epoch: Mapping[str, Any]) -> str:
    number = epoch["epoch"]
    rows = [
        ("Head digest", _code(epoch["head_digest"])),
        ("Previous head digest", _code(epoch["prev_head_digest"]) if epoch["prev_head_digest"] else "&mdash; (genesis)"),
        ("Merkle root", _code(epoch["root_hex"])),
        ("Verdicts digest", _code(epoch["verdicts_digest"])),
        ("Tree size", _esc(epoch["tree_size"])),
        ("Signer", _code(epoch["signer"])),
        ("Issued at", _esc(epoch["issued_at"])),
    ]
    head_rows = "".join("<tr><th scope=\"row\">%s</th><td>%s</td></tr>" % (_esc(label), value) for label, value in rows)
    counts = epoch["counts"]
    count_rows = "".join(
        "<tr><th scope=\"row\">%s</th>%s</tr>" % (_esc(name), _cell(counts[name], "num"))
        for name in DECISIONS + (OTHER_DECISION,)
    )
    bucket_rows = "".join(
        "<tr><th scope=\"row\">%s &ndash; %s</th>%s</tr>"
        % (_esc(bucket["lower"]), _esc(bucket["upper"]), _cell(bucket["count"], "num"))
        for bucket in epoch["score_buckets"]
    )
    check_rows = "".join(
        "<tr><th scope=\"row\">%s</th><td>%s</td></tr>"
        % (_esc(check["index"]), "verified" if check["ok"] else "FAILED")
        for check in epoch["inclusion_checks"]
    ) or "<tr><td colspan=\"2\">no verdicts to check</td></tr>"

    verdict_rows = []
    for index, entry in enumerate(epoch["verdicts"][:MAX_ROWS_PER_EPOCH]):
        reason = entry.get("reason")
        if not isinstance(reason, str):
            reason = json.dumps(reason, sort_keys=True)
        verdict_rows.append(
            "<tr>%s%s%s%s%s</tr>"
            % (
                _cell(index, "num"),
                _cell(entry.get("hotkey")),
                _cell(entry.get("decision")),
                _cell(entry.get("score_ppm"), "num"),
                _cell(reason),
            )
        )
    omitted = len(epoch["verdicts"]) - len(verdict_rows)
    if omitted > 0:
        verdict_rows.append('<tr><td colspan="5">%s more records in transparency.json</td></tr>' % _esc(omitted))
    if not verdict_rows:
        verdict_rows.append('<tr><td colspan="5">no records</td></tr>')

    return """
<section>
<h2>Epoch %(number)s</h2>
<table>
<caption>Epoch %(number)s head commitment</caption>
<tbody>%(head_rows)s</tbody>
</table>
<div class="pair">
<table>
<caption>Epoch %(number)s verdict distribution</caption>
<thead><tr><th scope="col">Decision</th><th scope="col">Count</th></tr></thead>
<tbody>%(count_rows)s</tbody>
</table>
<table>
<caption>Epoch %(number)s score histogram (ppm buckets)</caption>
<thead><tr><th scope="col">Score range (ppm)</th><th scope="col">Count</th></tr></thead>
<tbody>%(bucket_rows)s</tbody>
</table>
</div>
<table>
<caption>Epoch %(number)s inclusion-proof spot checks</caption>
<thead><tr><th scope="col">Leaf index</th><th scope="col">Result</th></tr></thead>
<tbody>%(check_rows)s</tbody>
</table>
<table>
<caption>Epoch %(number)s verdict records (first %(shown)s)</caption>
<thead><tr><th scope="col">Index</th><th scope="col">Hotkey</th><th scope="col">Decision</th><th scope="col">Score (ppm)</th><th scope="col">Reason</th></tr></thead>
<tbody>%(verdict_rows)s</tbody>
</table>
</section>
""" % {
        "number": _esc(number),
        "head_rows": head_rows,
        "count_rows": count_rows,
        "bucket_rows": bucket_rows,
        "check_rows": check_rows,
        "verdict_rows": "".join(verdict_rows),
        "shown": _esc(min(len(epoch["verdicts"]), MAX_ROWS_PER_EPOCH)),
    }


def render_html(report: Mapping[str, Any], *, title: str = "Hetu epoch transparency") -> str:
    """Render the report as one self-contained HTML document."""
    chain = report["chain"]
    status = "verified" if chain["ok"] else "FAILED"
    chain_rows = "".join(
        "<tr>%s%s%s</tr>"
        % (
            _cell(epoch["epoch"], "num"),
            _cell(epoch["tree_size"], "num"),
            "<td>%s</td>" % _code(epoch["head_digest"]),
        )
        for epoch in report["epochs"]
    )
    totals = report["totals"]
    total_row = "".join(
        "<tr><th scope=\"row\">%s</th>%s</tr>" % (_esc(name), _cell(totals[name], "num"))
        for name in ("verdicts",) + DECISIONS + (OTHER_DECISION,)
    )
    epoch_sections = "".join(_render_epoch(epoch) for epoch in report["epochs"])
    error = ""
    if chain.get("error"):
        error = '<p class="error" role="alert">Chain error: %s</p>' % _esc(chain["error"])
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>
:root { color-scheme: light dark; --line: #d0d7de; --muted: #57606a; --bad: #b42318; }
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; line-height: 1.5;
       margin: 0 auto; max-width: 64rem; padding: 1.5rem; }
h1 { font-size: 1.6rem; margin: 0 0 .25rem; }
h2 { font-size: 1.2rem; margin: 2rem 0 .5rem; }
p { margin: .5rem 0; }
table { border-collapse: collapse; width: 100%%; margin: .75rem 0 1.25rem; }
caption { text-align: left; font-weight: 600; padding: .25rem 0; }
th, td { border: 1px solid var(--line); padding: .35rem .55rem; text-align: left; vertical-align: top; }
th { background: rgba(127, 127, 127, .12); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
code.hash { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .78em; word-break: break-all; }
.pair { display: grid; grid-template-columns: repeat(auto-fit, minmax(18rem, 1fr)); gap: 0 1.5rem; }
.muted { color: var(--muted); }
.error { color: var(--bad); font-weight: 600; }
@media (max-width: 40rem) { th, td { padding: .3rem .35rem; font-size: .9rem; } }
</style>
</head>
<body>
<main>
<h1>%(title)s</h1>
<p class="muted">Netuid %(netuid)s &middot; %(epoch_count)s epoch(s) &middot; %(verdicts)s verdict(s) &middot; chain %(status)s.</p>
%(error)s
<table>
<caption>Chain of epoch heads</caption>
<thead><tr><th scope="col">Epoch</th><th scope="col">Tree size</th><th scope="col">Head digest</th></tr></thead>
<tbody>%(chain_rows)s</tbody>
</table>
<table>
<caption>All-epoch totals</caption>
<tbody>%(total_row)s</tbody>
</table>
%(epoch_sections)s
<h2>How to check this page</h2>
<p>Each head signs the canonical (RFC 8785) JSON body over its BLAKE3 digest with Ed25519.
Every epoch's Merkle root uses RFC 6962 domain-separated hashing, so any independent
implementation can recompute it from the verdicts in <code>transparency.json</code>.
A later head commits to the previous head's digest, so altering one epoch's verdicts
breaks every head after it. This page needs no network access and runs no script.</p>
</main>
</body>
</html>
""" % {
        "title": _esc(title),
        "netuid": _esc(report["netuid"]),
        "epoch_count": _esc(len(report["epochs"])),
        "verdicts": _esc(totals["verdicts"]),
        "status": status,
        "error": error,
        "chain_rows": chain_rows,
        "total_row": total_row,
        "epoch_sections": epoch_sections,
    }


def write_transparency(
    directory: Path | str,
    html_path: Path | str,
    json_path: Path | str,
    *,
    title: str = "Hetu epoch transparency",
    generated_at: int | None = None,
    tile_root: Path | str | None = None,
    tiles_durable: bool = False,
) -> dict:
    """Build the report, write both artefacts, and return the report."""
    report = build_report(directory, generated_at=generated_at, tile_root=tile_root)
    html_path = Path(html_path)
    json_path = Path(json_path)
    html_path.write_text(render_html(report, title=title), encoding="utf-8")
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="transparency",
        description="Generate a self-contained transparency page over epoch heads and verdicts.",
        epilog=(
            "exit codes: 0 report written and chain verified, "
            "2 unusable input, 3 report written but chain verification failed"
        ),
    )
    parser.add_argument("--dir", required=True, type=Path, help="directory of <epoch>.head.json and <epoch>.verdicts.json")
    parser.add_argument("--out", type=Path, default=Path("transparency.html"), help="HTML output path")
    parser.add_argument("--json", type=Path, default=Path("transparency.json"), help="JSON report output path")
    parser.add_argument("--title", default="Hetu epoch transparency", help="page title")
    parser.add_argument("--issued-at", type=int, default=None, help="fixed generated_at (Unix seconds) for reproducible output")
    parser.add_argument(
        "--tiles",
        type=Path,
        default=None,
        help="tile store root; one store per epoch at <root>/<epoch>; overrides HETU_TILE_ROOT. No default",
    )
    parser.add_argument(
        "--no-tiles",
        action="store_true",
        help="ignore HETU_TILE_ROOT and rebuild every commitment from the verdicts",
    )
    parser.add_argument(
        "--tiles-durable",
        action="store_true",
        help="fsync every tile written (slow; atomic rename is the default guarantee)",
    )
    args = parser.parse_args(argv)

    tile_root = tile_wiring.resolve_tile_root(args.tiles, disabled=args.no_tiles)

    try:
        report = write_transparency(
            args.dir, args.out, args.json,
            title=args.title, generated_at=args.issued_at, tile_root=tile_root,
            tiles_durable=args.tiles_durable,
        )
    except (TransparencyError, OSError) as exc:
        print("cannot build transparency report: %s" % exc, file=sys.stderr)
        return 2
    if not report["chain"]["ok"]:
        print("chain verification failed: %s" % report["chain"]["error"], file=sys.stderr)
        return 3
    print("wrote %s and %s" % (args.out, args.json))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
