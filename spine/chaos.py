#!/usr/bin/env python3
"""Automated chaos tests around the Dirgha end-to-end spine.

    python3 spine/chaos.py --out /tmp/spine-chaos

Runs the real spine (``run_spine.py``) and the offline verifier
(``verify_spine.py``) through:

  baseline        one clean run, 19/19 checks
  kill/restart    SIGKILL before and after the state update at each stage
                  boundary (scan, guard, witness, pay), then --resume
  pay crash       the abundance adapter SIGKILLs itself after 2 and after 4
                  spend decisions; --resume replays the plan from the journal
                  and must reach the same decisions
  tamper          20 mutations across every artifact (scan, manifest, ledger,
                  truncation, evidence pack, DAK receipt, SCITT statement,
                  witness receipt, attestation, inclusion proof, epoch head,
                  checkpoint, pay receipt, rogue re-signs, binding re-signs,
                  rogue attestation policy, rogue witness policy)
  replay          the witness receipt ingests once and is an idempotent
                  duplicate after that
  offline copy    the verifier passes on a copy with no private keys and no
                  logs, and the verifier source imports no network/subprocess

Exit 0 only when every scenario passes. Writes ``chaos-report.json`` under
``--out``.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
HETU_ROOT = HERE.parent
HETU_SUBNET = HETU_ROOT / "hetu-subnet"
SPINE_NOW = 1_800_000_000
CRASH_STAGES = ("scan", "guard", "witness", "pay")

if str(HETU_SUBNET) not in sys.path:
    sys.path.insert(0, str(HETU_SUBNET))


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_spine(run_dir: Path, *extra: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(HERE / "run_spine.py"), "--run", str(run_dir), *extra]
    return subprocess.run(cmd, cwd=str(HETU_ROOT), capture_output=True, text=True, timeout=timeout)


def run_verify(run_dir: Path, timeout: int = 120) -> tuple[int, dict[str, Any]]:
    cmd = [sys.executable, str(HERE / "verify_spine.py"), "--run", str(run_dir), "--json"]
    result = subprocess.run(cmd, cwd=str(HETU_ROOT), capture_output=True, text=True, timeout=timeout)
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        report = {"ok": False, "checks": [], "passed": 0, "total": 0, "raw": result.stdout + result.stderr}
    return result.returncode, report


def copy_run(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("privkeys.json", "pay-key.pem", "*.log"),
    )


def failed_checks(report: dict[str, Any]) -> list[str]:
    return [check["name"] for check in report.get("checks", []) if not check["passed"]]


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def scenario_baseline(out: Path) -> tuple[bool, str]:
    run = out / "baseline"
    result = run_spine(run, "--fresh")
    if result.returncode != 0:
        return False, f"run exited {result.returncode}: {result.stderr.strip()[-300:]}"
    code, report = run_verify(run)
    if code != 0 or not report.get("ok"):
        return False, f"verify exited {code}, failed {failed_checks(report)}"
    return True, f"{report['passed']}/{report['total']} checks pass"


def scenario_crash(out: Path, stage: str, when: str) -> tuple[bool, str]:
    run = out / f"crash-{when}-{stage}"
    result = run_spine(run, "--fresh", f"--crash-{when}-state", stage)
    if result.returncode != -9:
        return False, f"expected SIGKILL (-9), got {result.returncode}: {result.stderr.strip()[-200:]}"
    state_path = run / "state.json"
    state = _load(state_path) if state_path.exists() else {"stages": {}}
    record = state.get("stages", {}).get(stage, {})
    if when == "before" and record.get("status") == "complete":
        return False, "state marked the stage complete before the crash"
    if when == "after" and record.get("status") != "complete":
        return False, "state did not mark the stage complete before the crash"
    resumed = run_spine(run, "--resume")
    if resumed.returncode != 0:
        return False, f"resume exited {resumed.returncode}: {resumed.stderr.strip()[-300:]}"
    code, report = run_verify(run)
    if code != 0 or not report.get("ok"):
        return False, f"verify after resume failed: {failed_checks(report)}"
    final = _load(state_path)["stages"]
    expected_attempts = 2 if when == "before" else 1
    if final[stage]["attempts"] != expected_attempts:
        return False, f"{stage} attempts={final[stage]['attempts']}, expected {expected_attempts}"
    order = ["scan", "guard", "witness", "pay", "verify"]
    for earlier in order[: order.index(stage)]:
        if final[earlier]["attempts"] != 1:
            return False, f"earlier stage {earlier} was re-run (attempts={final[earlier]['attempts']})"
    decisions = _load(run / "04-pay" / "spend-decisions.json")
    if decisions["settled_count"] != 2 or decisions["settled_total_micro"] != 50_000_000:
        return False, "pay decisions drifted after resume"
    return (
        True,
        f"SIGKILL {when} state at {stage}; resume ok; attempts={final[stage]['attempts']}; "
        f"verify {report['passed']}/{report['total']}",
    )


def scenario_pay_crash(out: Path, after: int) -> tuple[bool, str]:
    run = out / f"pay-crash-{after}"
    result = run_spine(run, "--fresh", "--pay-crash-after", str(after))
    if result.returncode == 0:
        return False, "expected the pay adapter to crash, but the run exited 0"
    journal = run / "04-pay" / "journal.jsonl"
    if not journal.exists():
        return False, "no journal written before the pay crash"
    lines = [line for line in journal.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(lines) != after:
        return False, f"journal has {len(lines)} lines, expected {after}"
    state = _load(run / "state.json")
    if state["stages"].get("pay", {}).get("status") == "complete":
        return False, "pay was marked complete despite the adapter crash"
    resumed = run_spine(run, "--resume")
    if resumed.returncode != 0:
        return False, f"resume exited {resumed.returncode}: {resumed.stderr.strip()[-300:]}"
    code, report = run_verify(run)
    if code != 0 or not report.get("ok"):
        return False, f"verify after pay resume failed: {failed_checks(report)}"
    decisions = _load(run / "04-pay" / "spend-decisions.json")
    if not decisions.get("resumed"):
        return False, "adapter did not report resumed=true"
    if decisions["settled_count"] != 2 or decisions["blocked_count"] != 3 or decisions["settled_total_micro"] != 50_000_000:
        return False, "spend decisions drifted after resume"
    final_journal = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(final_journal) != 5:
        return False, f"journal after resume has {len(final_journal)} lines, expected 5"
    baseline = _load(out / "baseline" / "04-pay" / "spend-decisions.json")
    pattern = [(item["intent"], item["settled"], item["reason"]) for item in decisions["intents"]]
    base_pattern = [(item["intent"], item["settled"], item["reason"]) for item in baseline["intents"]]
    if pattern != base_pattern:
        return False, f"outcome pattern differs from baseline: {pattern}"
    return (
        True,
        f"adapter SIGKILL after {after} decisions; journal resumed; 5 decisions match baseline; "
        f"verify {report['passed']}/{report['total']}",
    )


def _tamper_scan_findings(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "01-scan" / "arniko-findings.json"
    doc = _load(path)
    doc["findings"][0]["severity"] = "low"
    _dump(path, doc)


def _tamper_guard_manifest(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "02-guard" / "manifest.json"
    doc = _load(path)
    doc["approval_window_seconds"] = 99999
    _dump(path, doc)


def _tamper_guard_ledger(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "02-guard" / "ledger.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["verdict"] = "compliant"
    lines[1] = json.dumps(entry, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _truncate_guard_ledger(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "02-guard" / "ledger.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")


def _tamper_evidence_pack(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "02-guard" / "evidence-forbidden.json"
    doc = _load(path)
    doc["decision"]["verdict"] = "compliant"
    _dump(path, doc)


def _tamper_dak_receipt(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "02-guard" / "dak-receipts.json"
    doc = _load(path)
    doc[0]["decision"] = "REFUSE"
    _dump(path, doc)


def _tamper_scitt_statement(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "02-guard" / "scitt-statements.json"
    doc = _load(path)
    payload = doc[0]["payload"]
    doc[0]["payload"] = payload[:-4] + ("AAAA" if payload[-4:] != "AAAA" else "BBBB")
    _dump(path, doc)


def _tamper_witness_receipt(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "03-witness" / "spine-receipt.json"
    doc = _load(path)
    doc["body"]["guard"]["approved_amount_tusd8"] = 999
    _dump(path, doc)


def _tamper_attestation(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "03-witness" / "spine-receipt.intoto.json"
    doc = _load(path)
    signature = doc["signatures"][0]["sig"]
    doc["signatures"][0]["sig"] = ("A" if signature[0] != "A" else "B") + signature[1:]
    _dump(path, doc)


def _tamper_inclusion_proof(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "03-witness" / "inclusion-proof.json"
    doc = _load(path)
    node = doc["proof"][0]
    doc["proof"][0] = ("00" if node[:2] != "00" else "ff") + node[2:]
    _dump(path, doc)


def _tamper_epoch_head(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "03-witness" / "epoch-head.json"
    doc = _load(path)
    doc["root_hex"] = ("00" if doc["root_hex"][:2] != "00" else "ff") + doc["root_hex"][2:]
    _dump(path, doc)


def _tamper_checkpoint(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "03-witness" / "checkpoint.json"
    doc = _load(path)
    doc["witnesses"] = doc["witnesses"][:1]
    _dump(path, doc)


def _tamper_pay_receipt(run: Path, _priv: dict[str, Any]) -> None:
    path = run / "04-pay" / "spend-receipt.json"
    doc = _load(path)
    doc["payload"]["intents"][0]["amountMicro"] = 1
    _dump(path, doc)


def _resign_pay(doc: dict[str, Any], private_pem: str) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from verifier.verify_witness import canonicalise

    private = load_pem_private_key(private_pem.encode("ascii"), password=None)
    canonical = canonicalise(doc["payload"])
    doc["signature"] = base64.b64encode(private.sign(canonical)).decode("ascii")
    doc["canonical_digest_sha256"] = hashlib.sha256(canonical).hexdigest()


def _tamper_pay_resign_rogue(run: Path, _priv: dict[str, Any]) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = run / "04-pay" / "spend-receipt.json"
    doc = _load(path)
    doc["payload"]["intents"][0]["amountMicro"] = 1
    rogue = Ed25519PrivateKey.generate()
    rogue_pem = rogue.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")
    doc["public_key_pem"] = rogue.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    _resign_pay(doc, rogue_pem)
    _dump(path, doc)


def _tamper_pay_binding_resigned(run: Path, priv: dict[str, Any]) -> None:
    path = run / "04-pay" / "spend-receipt.json"
    doc = _load(path)
    doc["payload"]["guard_action_digest"] = "00" * 32
    _resign_pay(doc, priv["pay_pem"])
    _dump(path, doc)


def _tamper_pay_caps_resigned(run: Path, priv: dict[str, Any]) -> None:
    path = run / "04-pay" / "spend-receipt.json"
    doc = _load(path)
    intent = doc["payload"]["intents"][2]
    intent["settled"] = True
    intent["status"] = "settled"
    intent["reason"] = None
    intent["audit"]["action"] = "X402_PAYMENT_SETTLED"
    _resign_pay(doc, priv["pay_pem"])
    _dump(path, doc)


def _tamper_attestation_policy_rogue(run: Path, _priv: dict[str, Any]) -> None:
    from attestation.predicates import receipt_statement
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    rogue = Ed25519PrivateKey.generate()
    rogue_priv = rogue.private_bytes_raw().hex()
    rogue_pub = rogue.public_key().public_bytes_raw().hex()
    key_id = hashlib.sha256(bytes.fromhex(rogue_pub)).hexdigest()
    receipt_path = run / "03-witness" / "spine-receipt.json"
    receipt = _load(receipt_path)
    subject = receipt_statement(receipt)["subject"][0]
    policy = _load(run / "03-witness" / "attestation-policy.json")
    policy["keys"] = {key_id: {"label": "rogue", "pubkey": rogue_pub}}
    policy["requirements"][0]["signers"] = [key_id]
    policy["requirements"][0]["subjects"] = [{"name": subject["name"], "digest": subject["digest"]}]
    _dump(run / "03-witness" / "attestation-policy.json", policy)
    subprocess.run(
        [
            sys.executable,
            str(HETU_SUBNET / "dirgha-witness"),
            "attest",
            "receipt",
            "--receipt",
            str(receipt_path),
            "--key",
            rogue_priv,
            "--out",
            str(run / "03-witness" / "spine-receipt.intoto.json"),
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def _tamper_witness_policy_rogue(run: Path, _priv: dict[str, Any]) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ledger.checkpoint import cosign_checkpoint

    rogues = [Ed25519PrivateKey.generate() for _ in range(2)]
    rogue_pubs = [key.public_key().public_bytes_raw().hex() for key in rogues]
    policy = _load(run / "03-witness" / "witness-policy.json")
    policy["eras"][0]["witnesses"] = rogue_pubs
    _dump(run / "03-witness" / "witness-policy.json", policy)
    checkpoint = _load(run / "03-witness" / "checkpoint.json")
    checkpoint["witnesses"] = []
    for key in rogues:
        checkpoint = cosign_checkpoint(checkpoint, key.private_bytes_raw().hex())
    _dump(run / "03-witness" / "checkpoint.json", checkpoint)


def _tamper_witness_resign_rogue(run: Path, _priv: dict[str, Any]) -> None:
    from ledger.receipts import sign_receipt

    path = run / "03-witness" / "spine-receipt.json"
    doc = _load(path)
    unsigned = {key: value for key, value in doc.items() if key != "signature"}
    unsigned["body"]["guard"]["approved_amount_tusd8"] = 999
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    rogue = Ed25519PrivateKey.generate()
    unsigned["issuer"] = rogue.public_key().public_bytes_raw().hex()
    _dump(path, sign_receipt(unsigned, rogue.private_bytes_raw().hex()))


def _tamper_witness_binding_resigned(run: Path, priv: dict[str, Any]) -> None:
    from ledger.receipts import sign_receipt

    path = run / "03-witness" / "spine-receipt.json"
    doc = _load(path)
    unsigned = {key: value for key, value in doc.items() if key != "signature"}
    unsigned["body"]["scan"]["sha256"] = "00" * 32
    _dump(path, sign_receipt(unsigned, priv["witness"]))


TAMPER_CASES: list[tuple[str, Callable[[Path, dict[str, Any]], None], str]] = [
    ("tamper-scan-findings", _tamper_scan_findings, "scan.digest"),
    ("tamper-guard-manifest", _tamper_guard_manifest, "guard.manifest_signature"),
    ("tamper-guard-ledger", _tamper_guard_ledger, "guard.ledger_chain"),
    ("truncate-guard-ledger", _truncate_guard_ledger, "guard.ledger_checkpoint"),
    ("tamper-evidence-pack", _tamper_evidence_pack, "guard.evidence_pack"),
    ("tamper-dak-receipt", _tamper_dak_receipt, "guard.dak_chain"),
    ("tamper-scitt-statement", _tamper_scitt_statement, "guard.scitt_statements"),
    ("tamper-witness-receipt", _tamper_witness_receipt, "witness.receipt_signature"),
    ("tamper-attestation", _tamper_attestation, "witness.attestation"),
    ("tamper-inclusion-proof", _tamper_inclusion_proof, "witness.merkle_inclusion"),
    ("tamper-epoch-head", _tamper_epoch_head, "witness.epoch_head"),
    ("tamper-checkpoint", _tamper_checkpoint, "witness.checkpoint"),
    ("tamper-pay-receipt", _tamper_pay_receipt, "pay.receipt_signature"),
    ("tamper-pay-resign-rogue", _tamper_pay_resign_rogue, "pay.receipt_signature"),
    ("tamper-pay-binding-resigned", _tamper_pay_binding_resigned, "pay.binding"),
    ("tamper-pay-caps-resigned", _tamper_pay_caps_resigned, "pay.caps"),
    ("tamper-attestation-policy-rogue", _tamper_attestation_policy_rogue, "witness.attestation"),
    ("tamper-witness-policy-rogue", _tamper_witness_policy_rogue, "witness.checkpoint"),
    ("tamper-witness-resign-rogue", _tamper_witness_resign_rogue, "witness.receipt_signature"),
    ("tamper-witness-binding-resigned", _tamper_witness_binding_resigned, "spine.binding"),
]


def scenario_tamper(out: Path, name: str, mutate: Callable[[Path, dict[str, Any]], None], expected: str) -> tuple[bool, str]:
    baseline = out / "baseline"
    if not (baseline / "keys" / "privkeys.json").exists():
        return False, "baseline run missing; run the baseline scenario first"
    priv = _load(baseline / "keys" / "privkeys.json")
    run = out / "tamper" / name
    copy_run(baseline, run)
    mutate(run, priv)
    code, report = run_verify(run)
    failed = failed_checks(report)
    if code == 0 or report.get("ok"):
        return False, f"tampered copy still verified ({report.get('passed')}/{report.get('total')})"
    if expected not in failed:
        return False, f"expected {expected} to fail; failed checks were {failed}"
    return True, f"verify exit {code}; failed {', '.join(failed)}"


def scenario_receipt_replay(out: Path) -> tuple[bool, str]:
    from ledger.receipts import ReceiptStore

    run = out / "baseline"
    receipt = _load(run / "03-witness" / "spine-receipt.json")
    trust = _load(run / "03-witness" / "receipt-trust.json")
    store = ReceiptStore()
    first = store.ingest(receipt, trust, now=SPINE_NOW + 60, max_age_s=86400)
    second = store.ingest(receipt, trust, now=SPINE_NOW + 60, max_age_s=86400)
    third = store.ingest(receipt, trust, now=SPINE_NOW + 60, max_age_s=86400)
    passed = (
        first.status == "accepted"
        and second.status == "duplicate"
        and third.status == "duplicate"
        and len(store) == 1
    )
    return passed, f"ingest={first.status}, replay={second.status}, replay2={third.status}, store={len(store)}"


def scenario_offline_copy(out: Path) -> tuple[bool, str]:
    baseline = out / "baseline"
    copy = out / "offline-copy"
    copy_run(baseline, copy)
    if (copy / "keys" / "privkeys.json").exists() or (copy / "keys" / "pay-key.pem").exists():
        return False, "private key material was copied"
    code, report = run_verify(copy)
    if code != 0 or not report.get("ok"):
        return False, f"verify failed on the offline copy: {failed_checks(report)}"
    import ast

    tree = ast.parse((HERE / "verify_spine.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden = sorted(imported & {"socket", "urllib", "http", "requests", "httpx", "aiohttp", "subprocess"})
    if forbidden:
        return False, f"verifier imports {forbidden}"
    return True, f"verify passes without private keys or logs ({report['passed']}/{report['total']}); no network/subprocess imports"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chaos tests for the Dirgha spine")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--only", default=None, help="run only scenarios whose name contains this substring")
    args = parser.parse_args(argv)
    out: Path = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        results.append({"name": name, "passed": bool(passed), "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name} — {detail}")
        sys.stdout.flush()

    def wanted(name: str) -> bool:
        return args.only is None or args.only in name

    started = time.time()
    if wanted("baseline"):
        passed, detail = scenario_baseline(out)
        record("baseline", passed, detail)
        if not passed:
            print("baseline failed; skipping scenarios that depend on it", file=sys.stderr)
            _write_report(out, results, started)
            return 1

    for stage in CRASH_STAGES:
        for when in ("before", "after"):
            name = f"crash-{when}-{stage}"
            if wanted(name):
                passed, detail = scenario_crash(out, stage, when)
                record(name, passed, detail)

    for after in (2, 4):
        name = f"pay-crash-{after}"
        if wanted(name):
            passed, detail = scenario_pay_crash(out, after)
            record(name, passed, detail)

    for name, mutate, expected in TAMPER_CASES:
        if wanted(name):
            passed, detail = scenario_tamper(out, name, mutate, expected)
            record(name, passed, detail)

    if wanted("replay"):
        passed, detail = scenario_receipt_replay(out)
        record("replay-witness-receipt", passed, detail)

    if wanted("offline"):
        passed, detail = scenario_offline_copy(out)
        record("offline-copy", passed, detail)

    _write_report(out, results, started)
    failed = [item["name"] for item in results if not item["passed"]]
    print()
    if failed:
        print(f"CHAOS FAILED — {len(failed)} of {len(results)} scenarios failed: {', '.join(failed)}")
        return 1
    print(f"CHAOS PASSED — {len(results)}/{len(results)} scenarios held")
    return 0


def _write_report(out: Path, results: list[dict[str, Any]], started: float) -> None:
    report = {
        "schema": "spine.chaos-report/1",
        "ok": bool(results) and all(item["passed"] for item in results),
        "passed": sum(1 for item in results if item["passed"]),
        "total": len(results),
        "duration_ms": int((time.time() - started) * 1000),
        "scenarios": results,
    }
    (out / "chaos-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
