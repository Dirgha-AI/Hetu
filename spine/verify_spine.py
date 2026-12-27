#!/usr/bin/env python3
"""Offline verifier for the Dirgha end-to-end spine.

    python3 spine/verify_spine.py --run <run-dir> [--now <unix>] [--json]

Reads only the run directory's public artifacts and ``keys/pubkeys.json``.
It never reads ``keys/privkeys.json``, never opens a socket and never calls a
subprocess. Every check recomputes from bytes on disk:

  scan     arniko.findings/2 schema, sha256/blake3 digests, coverage, counts
  guard    manifest signature, ledger hash chain, signed ledger checkpoint,
           evidence pack, DAK receipt chain, SCITT signed statements
  witness  hetu-receipt/1 signature, in-toto DSSE attestation against policy,
           RFC 6962 Merkle inclusion proof, signed epoch head, 2-of-3
           checkpoint, receipt-store ingest + idempotent replay
  pay      Ed25519 signature over RFC 8785 canonical bytes, spend-cap
           recomputation (per-tx, daily, balance), audit events
  binding  witness receipt body digests == artifacts; pay receipt binds the
           witness receipt digest and the guard-approved action digest

Exit 0 when every check passes, 1 otherwise.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
HETU_ROOT = HERE.parent
HETU_SUBNET = HETU_ROOT / "hetu-subnet"
SPINE_NOW = 1_800_000_000
DAK_KEY_ID = "spine-dak-2026-12"
SCITT_KEY_ID = "spine-scitt-2026-12"


def _repo(env_name: str, default_name: str) -> Path:
    value = os.environ.get(env_name)
    if value:
        return Path(value).resolve()
    sibling = (HETU_ROOT.parent / default_name).resolve()
    if sibling.exists():
        return sibling
    nested = (HETU_ROOT / default_name).resolve()
    if nested.exists():
        return nested
    return sibling


LOKAHI_REPO = _repo("SPINE_LOKAHI", "lokahi")
for _path in (str(LOKAHI_REPO / "tools"), str(HETU_SUBNET)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _blake3_file(path: Path) -> str:
    import blake3

    return blake3.blake3(path.read_bytes()).hexdigest()


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"name": name, "passed": bool(passed), "detail": detail})

    def attempt(self, name: str, fn: Callable[[], tuple[bool, str]]) -> bool:
        try:
            passed, detail = fn()
        except Exception as exc:  # noqa: BLE001 - a broken artifact is a failed check
            passed, detail = False, f"{type(exc).__name__}: {exc}"
        self.add(name, passed, detail)
        return passed

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(check["passed"] for check in self.checks)

    def failed_names(self) -> list[str]:
        return [check["name"] for check in self.checks if not check["passed"]]

    def render(self) -> str:
        lines = []
        for check in self.checks:
            mark = "PASS" if check["passed"] else "FAIL"
            line = f"[{mark}] {check['name']}"
            if check["detail"]:
                line += f" — {check['detail']}"
            lines.append(line)
        passed = sum(1 for check in self.checks if check["passed"])
        lines.append("")
        if self.ok:
            lines.append(f"SPINE VERIFIED ({passed}/{len(self.checks)} checks)")
        else:
            lines.append(
                f"SPINE FAILED ({passed}/{len(self.checks)} checks; failed: {', '.join(self.failed_names())})"
            )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "spine.verify-report/1",
            "ok": self.ok,
            "passed": sum(1 for check in self.checks if check["passed"]),
            "total": len(self.checks),
            "checks": self.checks,
        }


def verify_run(run_dir: Path | str, now: int | None = None) -> Report:
    run_dir = Path(run_dir)
    eval_now = SPINE_NOW + 60 if now is None else int(now)
    report = Report()

    from attestation import load_envelopes_file, load_policy_file, verify_attestations
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from ledger.checkpoint import verify_checkpoint
    from ledger.head import verify_head
    from ledger.merkle import MerkleTree, verify_inclusion
    from ledger.receipts import (
        ReceiptStore,
        receipt_digest,
        verify_receipt,
        verify_receipt_document,
    )
    from lokahi import GENESIS, Manifest
    from lokahi_consent import Ed25519Verifier
    from lokahi_dak import PolicyPack, canonical_jcs, verify_receipt_chain
    from lokahi_evidence import _entry_hash, verify_evidence
    from lokahi_checkpoint import verify_checkpoint as verify_ledger_checkpoint
    from lokahi_scitt import verify_statement
    from verifier.verify_witness import canonicalise

    pub = _read_json(run_dir / "keys" / "pubkeys.json")

    # ------------------------------------------------------------------ scan
    findings_path = run_dir / "01-scan" / "arniko-findings.json"
    scan_summary = _read_json(run_dir / "01-scan" / "scan-summary.json")
    findings_doc = _read_json(findings_path)
    report.add(
        "scan.schema",
        findings_doc.get("schema") == "arniko.findings/2",
        str(findings_doc.get("schema")),
    )
    scan_sha = _sha256_file(findings_path)
    scan_blake = _blake3_file(findings_path)
    report.add(
        "scan.digest",
        scan_sha == scan_summary["sha256"] and scan_blake == scan_summary["blake3"],
        f"sha256 {scan_sha[:16]} blake3 {scan_blake[:16]}",
    )
    coverage = findings_doc["coverage"]
    scanners = findings_doc["scanners"]
    coverage_ok = (
        coverage.get("complete") is True
        and coverage.get("completed") == len(scanners)
        and all(scanner["status"] == "completed" for scanner in scanners)
        and len(findings_doc["findings"]) == findings_doc["summary"]["total"] == scan_summary["findings"]
    )
    report.add(
        "scan.coverage",
        coverage_ok,
        f"{coverage.get('completed')}/{len(scanners)} scanners completed, {len(findings_doc['findings'])} findings",
    )

    # ----------------------------------------------------------------- guard
    manifest_path = run_dir / "02-guard" / "manifest.json"
    manifest_doc = _read_json(manifest_path)
    guard_summary = _read_json(run_dir / "02-guard" / "guard-summary.json")
    entries = [
        json.loads(line)
        for line in (run_dir / "02-guard" / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    manifest = Manifest.from_dict(manifest_doc)
    manifest_verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(pub["manifest"]))
    manifest_sha = _sha256_file(manifest_path)
    report.add(
        "guard.manifest_signature",
        manifest.verify(manifest_verifier) and manifest_sha == guard_summary["manifest_sha256"],
        f"ed25519 verified, sha256 {manifest_sha[:16]}",
    )

    def check_ledger_chain() -> tuple[bool, str]:
        previous = GENESIS
        for index, entry in enumerate(entries):
            if entry.get("seq") != index or entry.get("prev") != previous:
                return False, f"entry {index}: seq/prev linkage broken"
            if _entry_hash(entry) != entry.get("hash"):
                return False, f"entry {index}: hash does not recompute"
            previous = entry["hash"]
        if entries[-1]["hash"] != guard_summary["ledger_head"] or len(entries) != guard_summary["ledger_count"]:
            return False, "ledger head or count disagrees with guard-summary"
        if entries[1]["verdict"] != "forbidden" or entries[3]["verdict"] != "compliant":
            return False, "expected entry 1 forbidden and entry 3 compliant"
        return True, f"{len(entries)} entries, head {entries[-1]['hash'][:16]}"

    report.attempt("guard.ledger_chain", check_ledger_chain)

    def check_ledger_checkpoint() -> tuple[bool, str]:
        checkpoint = _read_json(run_dir / "02-guard" / "ledger-checkpoint.json")
        result = verify_ledger_checkpoint(checkpoint, entries, key="ed25519pub:" + pub["manifest"])
        return (
            result.ok and result.status == "current",
            f"status={result.status} seq={result.checkpoint_seq}",
        )

    report.attempt("guard.ledger_checkpoint", check_ledger_checkpoint)

    def check_evidence() -> tuple[bool, str]:
        evidence_path = run_dir / "02-guard" / "evidence-forbidden.json"
        pack = _read_json(evidence_path)
        result = verify_evidence(pack, manifest_key="ed25519pub:" + pub["manifest"])
        decision = pack.get("decision", {})
        passed = (
            result.ok
            and decision.get("seq") == guard_summary["forbidden_seq"]
            and decision.get("verdict") == "forbidden"
            and decision.get("reasons") == guard_summary["forbidden_reasons"]
            and _sha256_file(evidence_path) == guard_summary["evidence_sha256"]
        )
        return passed, f"{sum(1 for c in result.checks if c['passed'])}/{len(result.checks)} checks, seq {decision.get('seq')} {decision.get('verdict')}"

    report.attempt("guard.evidence_pack", check_evidence)

    dak_pack_doc = _read_json(run_dir / "02-guard" / "dak-pack.json")
    dak_pack = PolicyPack.from_dict(dak_pack_doc)
    dak_receipts = _read_json(run_dir / "02-guard" / "dak-receipts.json")
    dak_checkpoints = _read_json(run_dir / "02-guard" / "dak-checkpoints.json")
    dak_verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(pub["dak"]))

    def check_dak_chain() -> tuple[bool, str]:
        result = verify_receipt_chain(
            dak_receipts,
            dak_checkpoints,
            keys={DAK_KEY_ID: dak_verifier},
            now=eval_now,
            expected_policy_digest=dak_pack.digest,
        )
        passed = (
            result.ok
            and dak_receipts[-1]["hash"] == guard_summary["dak_head"]
            and dak_pack.digest == guard_summary["dak_policy_digest"]
        )
        failed = [c["check"] for c in result.checks if not c["passed"]]
        return passed, f"{len(dak_receipts)} receipts, policy {dak_pack.digest[:16]}" + (f", failed {failed}" if failed else "")

    report.attempt("guard.dak_chain", check_dak_chain)

    scitt_statements = _read_json(run_dir / "02-guard" / "scitt-statements.json")
    scitt_keys = {SCITT_KEY_ID: pub["scitt"], DAK_KEY_ID: dak_verifier}

    def check_scitt() -> tuple[bool, str]:
        failed: list[str] = []
        for index, statement in enumerate(scitt_statements):
            result = verify_statement(
                statement,
                keys=scitt_keys,
                now=eval_now,
                expected_policy_digest=dak_pack.digest,
                receipt_chain=dak_receipts,
                receipt_checkpoints=dak_checkpoints,
            )
            if not result.ok:
                failed.append(f"statement {index}: " + ",".join(c["check"] for c in result.checks if not c["passed"]))
        approved_index = guard_summary["scitt_approved_index"]
        approved_sha = _sha256_bytes(canonical_jcs(scitt_statements[approved_index]))
        passed = (
            not failed
            and approved_sha == guard_summary["scitt_approved_sha256"]
            and len(scitt_statements) == guard_summary["scitt_statements"]
        )
        return passed, f"{len(scitt_statements)} statements, approved sha256 {approved_sha[:16]}" + (f", failed {failed}" if failed else "")

    report.attempt("guard.scitt_statements", check_scitt)

    # --------------------------------------------------------------- witness
    witness_summary = _read_json(run_dir / "03-witness" / "witness-summary.json")
    receipt_path = run_dir / "03-witness" / "spine-receipt.json"
    receipt = _read_json(receipt_path)
    witness_pub = pub["witness"]
    receipt_digest_hex = receipt_digest(receipt)
    report.add(
        "witness.receipt_signature",
        verify_receipt(receipt, witness_pub) and receipt_digest_hex == witness_summary["receipt_digest"],
        f"hetu-receipt/1 {receipt_digest_hex[:16]}",
    )

    def check_attestation() -> tuple[bool, str]:
        envelopes = load_envelopes_file(str(run_dir / "03-witness" / "spine-receipt.intoto.json"))
        policy, _info = load_policy_file(str(run_dir / "03-witness" / "attestation-policy.json"))
        result = verify_attestations(envelopes, policy, now=eval_now)
        return result.ok, f"policy {result.policy_digest[:16]}, {len(envelopes)} envelope(s)"

    report.attempt("witness.attestation", check_attestation)

    approved_sha = _sha256_bytes(canonical_jcs(scitt_statements[guard_summary["scitt_approved_index"]]))
    leaves_hex = [scan_sha, entries[-1]["hash"], approved_sha, receipt_digest_hex]
    leaves = [bytes.fromhex(value) for value in leaves_hex]
    tree = MerkleTree.from_leaves(leaves)
    root_hex = tree.root_hex()

    def check_merkle() -> tuple[bool, str]:
        bundle = _read_json(run_dir / "03-witness" / "inclusion-proof.json")
        head = _read_json(run_dir / "03-witness" / "epoch-head.json")
        proof = [bytes.fromhex(node) for node in bundle["proof"]]
        passed = (
            bundle["kind"] == "inclusion"
            and bundle["root_hex"] == root_hex == head["root_hex"]
            and bundle["leaf_hex"] == receipt_digest_hex
            and bundle["index"] == 3
            and bundle["tree_size"] == 4
            and verify_inclusion(leaves[3], 3, 4, proof, root_hex)
        )
        return passed, f"leaf 3 of 4 under root {root_hex[:16]}"

    report.attempt("witness.merkle_inclusion", check_merkle)

    def check_head() -> tuple[bool, str]:
        head = _read_json(run_dir / "03-witness" / "epoch-head.json")
        passed = verify_head(head, pub["head"]) and head["root_hex"] == root_hex and head["tree_size"] == 4
        return passed, f"epoch {head['epoch']} root {head['root_hex'][:16]}"

    report.attempt("witness.epoch_head", check_head)

    def check_checkpoint() -> tuple[bool, str]:
        head = _read_json(run_dir / "03-witness" / "epoch-head.json")
        checkpoint = _read_json(run_dir / "03-witness" / "checkpoint.json")
        witness_policy = _read_json(run_dir / "03-witness" / "witness-policy.json")
        summary = verify_checkpoint(checkpoint, witness_policy, head=head, head_key=pub["head"])
        passed = summary["ok"] and summary["witness_count"] >= summary["threshold"] and summary["threshold"] == 2
        return passed, f"{summary['witness_count']} witnesses, threshold {summary['threshold']}"

    report.attempt("witness.checkpoint", check_checkpoint)

    def check_ingest() -> tuple[bool, str]:
        trust = _read_json(run_dir / "03-witness" / "receipt-trust.json")
        info = verify_receipt_document(receipt, trust, now=eval_now, max_age_s=86400)
        store = ReceiptStore()
        first = store.ingest(receipt, trust, now=eval_now, max_age_s=86400)
        second = store.ingest(receipt, trust, now=eval_now, max_age_s=86400)
        passed = (
            info.get("ok") is True
            and first.status == "accepted"
            and second.status == "duplicate"
            and len(store) == 1
        )
        return passed, f"ingest={first.status}, replay={second.status}, store={len(store)}"

    report.attempt("witness.receipt_ingest", check_ingest)

    # ------------------------------------------------------------------- pay
    pay_path = run_dir / "04-pay" / "spend-receipt.json"
    pay_receipt = _read_json(pay_path)
    pay_payload = pay_receipt["payload"]

    def check_pay_signature() -> tuple[bool, str]:
        public_key = load_pem_public_key(pay_receipt["public_key_pem"].encode("ascii"))
        signature = base64.b64decode(pay_receipt["signature"])
        canonical = canonicalise(pay_payload)
        public_key.verify(signature, canonical)
        digest_ok = pay_receipt["canonical_digest_sha256"] == _sha256_bytes(canonical)
        key_ok = pay_receipt["public_key_pem"].strip() == pub["pay_pem"].strip()
        return digest_ok and key_ok, f"ed25519 over RFC 8785 bytes, sha256 {pay_receipt['canonical_digest_sha256'][:16]}"

    report.attempt("pay.receipt_signature", check_pay_signature)

    def check_pay_caps() -> tuple[bool, str]:
        entity = pay_payload["entity"]
        per_tx = int(entity["perTxLimitMicro"])
        daily = int(entity["dailySpendLimitMicro"])
        running = 0
        problems: list[str] = []
        settled_count = 0
        for intent in pay_payload["intents"]:
            name = intent["intent"]
            amount = int(intent["amountMicro"])
            audit = intent.get("audit", {})
            if intent["settled"]:
                settled_count += 1
                if amount > per_tx:
                    problems.append(f"{name}: settled above per-tx cap")
                if running + amount > daily:
                    problems.append(f"{name}: settled above daily cap")
                running += amount
                if intent["status"] != "settled" or audit.get("action") != "X402_PAYMENT_SETTLED":
                    problems.append(f"{name}: settled intent has wrong status/audit")
            else:
                reason = intent.get("reason") or ""
                if intent["status"] != "blocked" or audit.get("action") != "X402_PAYMENT_BLOCKED":
                    problems.append(f"{name}: blocked intent has wrong status/audit")
                if reason.startswith("Daily Spend Cap"):
                    if not (running + amount > daily):
                        problems.append(f"{name}: daily-cap reason does not bind ({running}+{amount} <= {daily})")
                elif reason.startswith("Per-Transaction Cap"):
                    if not (amount > per_tx):
                        problems.append(f"{name}: per-tx reason does not bind ({amount} <= {per_tx})")
                else:
                    problems.append(f"{name}: unrecognised block reason {reason!r}")
        if running != int(entity["dailySpentMicro"]):
            problems.append(f"dailySpentMicro {entity['dailySpentMicro']} != settled total {running}")
        if int(entity["balanceMicro"]) != int(entity["initialBalanceMicro"]) - running:
            problems.append("balanceMicro != initialBalanceMicro - settled total")
        if settled_count != 2 or len(pay_payload["intents"]) != 5:
            problems.append(f"expected 2 settled of 5, got {settled_count} of {len(pay_payload['intents'])}")
        return not problems, (
            f"{settled_count} settled ({running / 1e6:.2f} tUSD8), "
            f"{len(pay_payload['intents']) - settled_count} blocked; per-tx {per_tx / 1e6:.0f}, daily {daily / 1e6:.0f}"
            + (f"; problems: {problems}" if problems else "")
        )

    report.attempt("pay.caps", check_pay_caps)

    def check_pay_binding() -> tuple[bool, str]:
        approved_digest = guard_summary["approved_action_digest"]
        settled = [intent for intent in pay_payload["intents"] if intent["settled"]]
        passed = (
            pay_payload["witness_receipt_digest"] == receipt_digest_hex
            and pay_payload["guard_action_digest"] == approved_digest == entries[3].get("action_digest")
            and int(pay_payload["approved_amount_tusd8"]) == int(guard_summary["approved_amount_tusd8"])
            and bool(settled)
            and int(settled[0]["amountMicro"]) == int(pay_payload["approved_amount_tusd8"]) * 1_000_000
        )
        return passed, f"witness {receipt_digest_hex[:16]}, guard action {approved_digest[:16]}, first settled {settled[0]['amountMicro'] / 1e6:.2f} tUSD8"

    report.attempt("pay.binding", check_pay_binding)

    # --------------------------------------------------------------- binding
    def check_spine_binding() -> tuple[bool, str]:
        body = receipt["body"]
        passed = (
            body["scan"]["sha256"] == scan_sha
            and body["scan"]["blake3"] == scan_blake
            and body["scan"]["findings"] == len(findings_doc["findings"])
            and body["guard"]["manifest_sha256"] == manifest_sha
            and body["guard"]["ledger_head"] == entries[-1]["hash"]
            and body["guard"]["ledger_count"] == len(entries)
            and body["guard"]["approved_action_digest"] == entries[3].get("action_digest")
            and body["guard"]["dak_head"] == dak_receipts[-1]["hash"]
            and body["guard"]["scitt_statement_sha256"] == approved_sha
            and body["policy"]["dak_policy_digest"] == dak_pack.digest
        )
        return passed, "receipt body digests match scan, guard ledger, SCITT statement, DAK chain"

    report.attempt("spine.binding", check_spine_binding)

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Dirgha spine run offline")
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--now", type=int, default=None, help="evaluation time in Unix seconds")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    report = verify_run(args.run, now=args.now)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.render())
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
