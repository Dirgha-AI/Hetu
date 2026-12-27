#!/usr/bin/env python3
"""Dirgha end-to-end spine — one reproducible sandbox demo.

    Scan (Arniko) -> Guard (Lokahi) -> Witness SCITT (Hetu) -> Pay spend cap
    (Abundance) -> offline verify.

Run it with the four repositories checked out side by side:

    arniko/  lokahi/  Hetu/  abundance/

and the Python dependencies installed (``pip install -e Hetu``,
``pip install -e "lokahi[signatures]"``, ``pnpm install && pnpm build`` in
arniko, ``npm ci`` in abundance). Then:

    python3 spine/run_spine.py --run /tmp/spine-run

Every stage writes its artifacts under ``<run>/`` and records completion in
``<run>/state.json``. The final stage runs ``verify_spine.py`` offline against
the public keys in ``<run>/keys/pubkeys.json`` and exits 0 only when every
check passes.

Chaos hooks (used by ``spine/chaos.py``):

    --crash-before-state STAGE   SIGKILL after STAGE writes its artifacts but
                                 before state.json records it (resume re-runs it)
    --crash-after-state STAGE    SIGKILL after state.json records STAGE
                                 (resume skips it)
    --pay-crash-after N          the abundance adapter SIGKILLs itself after N
                                 spend decisions; resume replays the plan
    --resume                     continue a run directory left by a crash

The demo pins its clock to 2027-01-15T08:00:00Z (``--now`` overrides) so the
guard, DAK, checkpoint and attestation timestamps are reproducible.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
HETU_ROOT = HERE.parent
HETU_SUBNET = HETU_ROOT / "hetu-subnet"

SPINE_NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
STAGES = ("scan", "guard", "witness", "pay", "verify")
SCAN_TOOLS = "arniko-secrets,arniko-iac"
PAYEE = "0x5e11e70000000000000000000000000000000001"
RESOURCE = "spine-depth-frame"
APPROVED_AMOUNT_TUSD8 = 25
DAK_KEY_ID = "spine-dak-2026-12"
SCITT_KEY_ID = "spine-scitt-2026-12"
APPROVER_IDS = ("steward:finance", "steward:security", "steward:ops")
CHECKPOINT_THRESHOLD = 2


class SpineError(RuntimeError):
    """A stage could not complete; the message names the step and the reason."""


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


ARNIKO_REPO = _repo("SPINE_ARNIKO", "arniko")
LOKAHI_REPO = _repo("SPINE_LOKAHI", "lokahi")
ABUNDANCE_REPO = _repo("SPINE_ABUNDANCE", "abundance")


def _bootstrap_imports() -> None:
    for path in (str(LOKAHI_REPO / "tools"), str(HETU_SUBNET)):
        if path not in sys.path:
            sys.path.insert(0, path)


_bootstrap_imports()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def blake3_file(path: Path) -> str:
    import blake3

    return blake3.blake3(path.read_bytes()).hexdigest()


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

def _new_ed25519() -> tuple[str, str]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    return private.private_bytes_raw().hex(), private.public_key().public_bytes_raw().hex()


def _new_pay_pem() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    priv_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def ensure_keys(run_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load the run's keys or generate them once; resume reuses the same keys."""
    keys_dir = run_dir / "keys"
    priv_path = keys_dir / "privkeys.json"
    pub_path = keys_dir / "pubkeys.json"
    if priv_path.exists() and pub_path.exists():
        return read_json(priv_path), read_json(pub_path)

    keys_dir.mkdir(parents=True, exist_ok=True)
    priv: dict[str, Any] = {"schema": "spine.privkeys/1"}
    pub: dict[str, Any] = {"schema": "spine.pubkeys/1"}
    for name in ("manifest", "dak", "scitt", "witness", "head"):
        priv[name], pub[name] = _new_ed25519()
    priv["approvers"], pub["approvers"] = {}, {}
    for approver in APPROVER_IDS:
        priv["approvers"][approver], pub["approvers"][approver] = _new_ed25519()
    priv["checkpoint_witnesses"], pub["checkpoint_witnesses"] = [], []
    for _ in range(3):
        private_hex, public_hex = _new_ed25519()
        priv["checkpoint_witnesses"].append(private_hex)
        pub["checkpoint_witnesses"].append(public_hex)
    priv["dak_hmac"] = os.urandom(32).hex()
    priv["pay_pem"], pub["pay_pem"] = _new_pay_pem()

    priv_path.write_text(json.dumps(priv, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(priv_path, 0o600)
    atomic_write_json(pub_path, pub)
    return priv, pub


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def load_state(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "state.json"
    if path.exists():
        return read_json(path)
    return {"schema": "spine.state/1", "stages": {}}


def save_state(run_dir: Path, state: dict[str, Any]) -> None:
    atomic_write_json(run_dir / "state.json", state)


STAGE_ARTIFACTS = {
    "scan": ("01-scan/arniko-findings.json", "01-scan/scan-summary.json"),
    "guard": (
        "02-guard/manifest.json",
        "02-guard/ledger.jsonl",
        "02-guard/ledger-checkpoint.json",
        "02-guard/evidence-forbidden.json",
        "02-guard/dak-receipts.json",
        "02-guard/scitt-statements.json",
        "02-guard/guard-summary.json",
    ),
    "witness": (
        "03-witness/spine-receipt.json",
        "03-witness/spine-receipt.intoto.json",
        "03-witness/attestation-policy.json",
        "03-witness/epoch-head.json",
        "03-witness/checkpoint.json",
        "03-witness/witness-summary.json",
    ),
    "pay": ("04-pay/spend-receipt.json", "04-pay/spend-decisions.json"),
    "verify": ("05-verify/verify-report.json",),
}


def stage_artifacts_present(run_dir: Path, stage: str) -> bool:
    return all((run_dir / rel).exists() for rel in STAGE_ARTIFACTS[stage])


# ---------------------------------------------------------------------------
# Stage 1 — Scan (Arniko)
# ---------------------------------------------------------------------------

def stage_scan(run_dir: Path, args: argparse.Namespace) -> None:
    out_dir = run_dir / "01-scan"
    out_dir.mkdir(parents=True, exist_ok=True)
    findings_path = out_dir / "arniko-findings.json"
    cli = ARNIKO_REPO / "dist" / "cli.js"
    if not cli.exists():
        raise SpineError(f"arniko CLI not built at {cli}; run `pnpm install && pnpm build` in {ARNIKO_REPO}")
    target = HERE / "fixtures" / "target"
    node = os.environ.get("SPINE_NODE", "node")
    cmd = [
        node,
        str(cli),
        "scan",
        "--target",
        str(target),
        "--tools",
        SCAN_TOOLS,
        "--format",
        "json",
        "--fail-on",
        "none",
        "--no-graph",
        "-o",
        str(findings_path),
    ]
    result = subprocess.run(cmd, cwd=str(ARNIKO_REPO), capture_output=True, text=True)
    atomic_write_text(
        out_dir / "scan.log",
        "$ " + " ".join(cmd) + "\n" + result.stdout + result.stderr,
    )
    if result.returncode != 0:
        raise SpineError(f"arniko scan exited {result.returncode}; see {out_dir / 'scan.log'}")
    if not findings_path.exists():
        raise SpineError("arniko scan exited 0 but wrote no findings document")

    document = read_json(findings_path)
    if document.get("schema") != "arniko.findings/2":
        raise SpineError(f"unexpected findings schema {document.get('schema')!r}")
    coverage = document["coverage"]
    scanners = document["scanners"]
    if not coverage.get("complete"):
        raise SpineError("arniko scan coverage is incomplete")
    if len(document["findings"]) != document["summary"]["total"]:
        raise SpineError("arniko findings count disagrees with summary.total")

    summary = {
        "schema": "spine.scan-summary/1",
        "findings_schema": document["schema"],
        "sha256": sha256_file(findings_path),
        "blake3": blake3_file(findings_path),
        "findings": len(document["findings"]),
        "severity": document["summary"],
        "states": document["states"],
        "coverage": {
            "complete": coverage["complete"],
            "completed": coverage["completed"],
            "failed": coverage["failed"],
            "scanners": [
                {"id": s["id"], "status": s["status"], "findings": s["findings"]}
                for s in scanners
            ],
        },
        "engine": f"{document['engine']['name']} {document['engine']['version']}",
        "target": "spine/fixtures/target",
        "scan_id": document["scan"]["id"],
    }
    atomic_write_json(out_dir / "scan-summary.json", summary)
    print(
        f"  scan: {summary['findings']} findings ({summary['severity']['critical']} critical, "
        f"{summary['severity']['high']} high), {coverage['completed']} scanners completed, "
        f"sha256 {summary['sha256'][:16]}"
    )


# ---------------------------------------------------------------------------
# Stage 2 — Guard (Lokahi)
# ---------------------------------------------------------------------------

def stage_guard(run_dir: Path, args: argparse.Namespace) -> None:
    from lokahi import Approval, Manifest
    from lokahi_consent import Ed25519Signer, Ed25519Verifier
    from lokahi_dak import DAKEvaluator, PolicyPack, ReceiptIssuer, canonical_jcs, verify_receipt_chain
    from lokahi_evidence import build_evidence, verify_evidence
    from lokahi_checkpoint import build_checkpoint, verify_checkpoint
    from lokahi_scitt import verify_statement, wrap_receipts
    from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway

    priv, pub = ensure_keys(run_dir)
    now = args.now
    out_dir = run_dir / "02-guard"
    out_dir.mkdir(parents=True, exist_ok=True)
    scan = read_json(run_dir / "01-scan" / "scan-summary.json")

    manifest_signer = Ed25519Signer.from_private_bytes(bytes.fromhex(priv["manifest"]))
    approver_signers = {
        operator: Ed25519Signer.from_private_bytes(bytes.fromhex(priv["approvers"][operator]))
        for operator in APPROVER_IDS
    }
    manifest = Manifest(
        node="spine:agent-gateway",
        informational=["scan_report", "payment_intent"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:dirgha.example/spine",
        tools={
            "scan.report": {"class": "read", "args": {"scan_id": "scan_report"}},
            "pay.x402": {
                "class": "irreversible",
                "args": {
                    "amount_tusd8": "payment_intent",
                    "payee": "payment_intent",
                    "resource": "payment_intent",
                },
            },
        },
        approval_window_seconds=900,
    ).sign(manifest_signer)
    manifest_doc = manifest.to_dict()
    manifest_doc["signature"] = manifest.signature
    manifest_path = out_dir / "manifest.json"
    atomic_write_json(manifest_path, manifest_doc)

    store = ApprovalStore()
    gateway = LokahiMCPGateway(
        manifest, manifest_signer, approvers=approver_signers, approval_store=store
    )

    def call(msg_id: int, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }

    pay_args = {"amount_tusd8": APPROVED_AMOUNT_TUSD8, "payee": PAYEE, "resource": RESOURCE}
    log_lines: list[str] = []

    def record(label: str, response: dict[str, Any]) -> None:
        allowed = bool(response.get("allowed"))
        if allowed:
            receipt = response.get("lokahi_receipt", {})
            reasons = receipt.get("reasons", [])
            verdict = receipt.get("verdict")
            digest = receipt.get("action_digest")
        else:
            data = response.get("error", {}).get("data", {})
            reasons = data.get("reasons", [])
            verdict = data.get("verdict")
            digest = data.get("action_digest")
        log_lines.append(
            f"{label}: allowed={allowed} verdict={verdict} reasons={reasons} action_digest={digest}"
        )

    r_read = gateway.intercept(call(1, "scan.report", {"scan_id": scan["scan_id"]}), now=now)
    record("scan.report", r_read)
    r_shell = gateway.intercept(call(2, "shell.exec", {"cmd": "rm -rf /"}), now=now)
    record("shell.exec", r_shell)
    r_escalate = gateway.intercept(call(3, "pay.x402", pay_args), now=now)
    record("pay.x402 (no consent)", r_escalate)
    if r_escalate.get("allowed") is not False:
        raise SpineError("guard: irreversible pay.x402 without consent was not escalated")
    action_digest = r_escalate["error"]["data"]["action_digest"]
    for index, (operator, signer) in enumerate(sorted(approver_signers.items())):
        store.add(
            Approval(
                operator,
                f"device-{index}",
                "yes",
                action_digest,
                "2027-02-01T00:00:00Z",
                f"{action_digest[:12]}-{operator}",
            ).sign(signer)
        )
    r_approved = gateway.intercept(call(4, "pay.x402", pay_args), now=now + 60)
    record("pay.x402 (3-of-3 consent)", r_approved)
    if r_approved.get("allowed") is not True:
        raise SpineError("guard: approved pay.x402 was not allowed")

    entries = [dict(entry) for entry in gateway.ledger.entries]
    if len(entries) != 4:
        raise SpineError(f"guard: expected 4 ledger entries, got {len(entries)}")
    if entries[1]["verdict"] != "forbidden" or entries[3]["verdict"] != "compliant":
        raise SpineError("guard: ledger verdicts do not match the expected decisions")
    atomic_write_text(
        out_dir / "ledger.jsonl",
        "".join(json.dumps(entry, sort_keys=True) + "\n" for entry in entries),
    )

    manifest_pub = pub["manifest"]
    manifest_key_text = "ed25519pub:" + manifest_pub
    checkpoint = build_checkpoint(entries, manifest.node, manifest_signer, ts=now)
    atomic_write_json(out_dir / "ledger-checkpoint.json", checkpoint)
    checkpoint_report = verify_checkpoint(checkpoint, entries, key=manifest_key_text)
    atomic_write_json(
        out_dir / "ledger-checkpoint-verify.json",
        {
            "ok": checkpoint_report.ok,
            "status": checkpoint_report.status,
            "checkpoint_seq": checkpoint_report.checkpoint_seq,
            "head_seq": checkpoint_report.head_seq,
            "checks": checkpoint_report.checks,
        },
    )
    if not checkpoint_report.ok or checkpoint_report.status != "current":
        raise SpineError("guard: ledger checkpoint did not verify as current")

    evidence = build_evidence(entries, 1, manifest, created_at=now)
    evidence_path = out_dir / "evidence-forbidden.json"
    atomic_write_json(evidence_path, evidence)
    evidence_report = verify_evidence(evidence, manifest_key=manifest_key_text)
    atomic_write_json(
        out_dir / "evidence-verification.json",
        {"ok": evidence_report.ok, "checks": evidence_report.checks},
    )
    if not evidence_report.ok:
        raise SpineError("guard: evidence pack for the forbidden call did not verify")

    dak_pack_doc = {
        "pack_id": "spine-dak",
        "version": "1",
        "description": "Spine demo DAK pack: scan report read, payment intent money, shell exec denied.",
        "tool_class_map": {"scan.report": "read", "pay.x402": "money", "shell.exec": "code_exec"},
        "deny_tools": ["shell.exec"],
        "allowlisted_code_exec_tools": [],
        "obligations_by_tool_class": {
            "read": ["log", "receipt"],
            "money": ["log", "receipt", "verified_approval"],
        },
        "flood": {"max_irreversible_in_window": 100, "window_seconds": 3600},
        "money_cap_minor": None,
        "expires_at": "2030-01-01T00:00:00Z",
    }
    atomic_write_json(out_dir / "dak-pack.json", dak_pack_doc)
    pack = PolicyPack.from_dict(dak_pack_doc)
    dak_signer = Ed25519Signer.from_private_bytes(bytes.fromhex(priv["dak"]))
    issuer = ReceiptIssuer(
        tenant_id="spine",
        hmac_key=bytes.fromhex(priv["dak_hmac"]),
        signer=dak_signer,
        key_id=DAK_KEY_ID,
        checkpoint_every=1,
        ttl_seconds=3600,
    )
    evaluator = DAKEvaluator(pack, shadow=False, issuer=issuer)
    dak_allow = evaluator.evaluate_tool_call(
        "pay.x402",
        pay_args,
        principal_kind="agent",
        approval="verified",
        residency="allowed",
        provenance="capability_token",
        now=now,
        nonce="spine-pay-approved",
    )
    dak_unapproved = evaluator.evaluate_tool_call(
        "pay.x402",
        pay_args,
        principal_kind="agent",
        approval="missing",
        residency="allowed",
        provenance="capability_token",
        now=now,
        nonce="spine-pay-unapproved",
    )
    dak_shell = evaluator.evaluate_tool_call(
        "shell.exec",
        {"cmd": "rm -rf /"},
        principal_kind="agent",
        approval="missing",
        residency="allowed",
        provenance="capability_token",
        now=now,
        nonce="spine-shell-exec",
    )
    dak_read = evaluator.evaluate_tool_call(
        "scan.report",
        {"scan_id": scan["scan_id"]},
        principal_kind="agent",
        approval="missing",
        residency="allowed",
        provenance="capability_token",
        now=now,
        nonce="spine-scan-report",
    )
    decisions = {
        "allow": dak_allow.decision.decision,
        "refuse_unapproved": dak_unapproved.decision.decision,
        "refuse_shell": dak_shell.decision.decision,
        "allow_read": dak_read.decision.decision,
    }
    if decisions != {"allow": "ALLOW", "refuse_unapproved": "REFUSE", "refuse_shell": "REFUSE", "allow_read": "ALLOW"}:
        raise SpineError(f"guard: unexpected DAK decisions {decisions}")
    receipts = issuer.receipts
    dak_checkpoints = issuer.checkpoints
    atomic_write_json(out_dir / "dak-receipts.json", receipts)
    atomic_write_json(out_dir / "dak-checkpoints.json", dak_checkpoints)
    dak_verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(pub["dak"]))
    chain_report = verify_receipt_chain(
        receipts,
        dak_checkpoints,
        keys={DAK_KEY_ID: dak_verifier},
        now=now + 60,
        expected_policy_digest=pack.digest,
    )
    atomic_write_json(
        out_dir / "dak-verification.json",
        {
            "ok": chain_report.ok,
            "policy_digest": pack.digest,
            "head": receipts[-1]["hash"],
            "checks": chain_report.checks,
        },
    )
    if not chain_report.ok:
        raise SpineError("guard: DAK receipt chain did not verify")

    scitt_signer = Ed25519Signer.from_private_bytes(bytes.fromhex(priv["scitt"]))
    statements = wrap_receipts(receipts, dak_checkpoints, signer=scitt_signer, key_id=SCITT_KEY_ID)
    atomic_write_json(out_dir / "scitt-statements.json", statements)
    scitt_keys = {SCITT_KEY_ID: pub["scitt"], DAK_KEY_ID: dak_verifier}
    scitt_reports = []
    for statement in statements:
        report = verify_statement(
            statement,
            keys=scitt_keys,
            now=now + 60,
            expected_policy_digest=pack.digest,
            receipt_chain=receipts,
            receipt_checkpoints=dak_checkpoints,
        )
        scitt_reports.append(
            {"ok": report.ok, "failed": [c["check"] for c in report.checks if not c["passed"]]}
        )
    atomic_write_json(out_dir / "scitt-verification.json", scitt_reports)
    if not all(report["ok"] for report in scitt_reports):
        raise SpineError("guard: SCITT statement verification failed")

    approved_statement_sha256 = sha256_bytes(canonical_jcs(statements[0]))
    guard_summary = {
        "schema": "spine.guard-summary/1",
        "manifest_sha256": sha256_file(manifest_path),
        "manifest_node": manifest.node,
        "ledger_count": len(entries),
        "ledger_head": entries[-1]["hash"],
        "entries": [
            {
                "seq": entry["seq"],
                "tool": entry["tool"],
                "verdict": entry["verdict"],
                "outcome": entry["outcome"],
                "reasons": entry["reasons"],
                "action_digest": entry.get("action_digest"),
                "hash": entry["hash"],
            }
            for entry in entries
        ],
        "forbidden_seq": 1,
        "forbidden_reasons": entries[1]["reasons"],
        "approved_seq": 3,
        "approved_action_digest": entries[3]["action_digest"],
        "approved_amount_tusd8": APPROVED_AMOUNT_TUSD8,
        "approved_payee": PAYEE,
        "approved_resource": RESOURCE,
        "evidence_sha256": sha256_file(evidence_path),
        "ledger_checkpoint_sha256": sha256_file(out_dir / "ledger-checkpoint.json"),
        "dak_policy_digest": pack.digest,
        "dak_head": receipts[-1]["hash"],
        "dak_receipts": len(receipts),
        "scitt_approved_index": 0,
        "scitt_approved_sha256": approved_statement_sha256,
        "scitt_statements": len(statements),
        "decisions": decisions,
    }
    atomic_write_json(out_dir / "guard-summary.json", guard_summary)
    atomic_write_text(out_dir / "guard.log", "\n".join(log_lines) + "\n")
    print(
        f"  guard: {len(entries)} ledger entries (1 forbidden, 1 escalated, 2 allowed), "
        f"head {guard_summary['ledger_head'][:16]}, DAK {len(receipts)} receipts, "
        f"{len(statements)} SCITT statements"
    )


# ---------------------------------------------------------------------------
# Stage 3 — Witness SCITT (Hetu)
# ---------------------------------------------------------------------------

def stage_witness(run_dir: Path, args: argparse.Namespace) -> None:
    from attestation.predicates import receipt_statement
    from ledger.checkpoint import cosign_checkpoint, sign_checkpoint, verify_checkpoint
    from ledger.head import sign_head, verify_head
    from ledger.merkle import MerkleTree, verify_inclusion
    from ledger.receipts import (
        ReceiptStore,
        receipt_digest,
        sign_receipt,
        verify_receipt_document,
    )
    from verifier.verify_witness import blake3_hex, canonicalise

    priv, pub = ensure_keys(run_dir)
    now = args.now
    out_dir = run_dir / "03-witness"
    out_dir.mkdir(parents=True, exist_ok=True)
    scan = read_json(run_dir / "01-scan" / "scan-summary.json")
    guard = read_json(run_dir / "02-guard" / "guard-summary.json")

    witness_priv = priv["witness"]
    witness_pub = pub["witness"]
    body = {
        "schema": "spine.spine-receipt/1",
        "decision": "ALLOW",
        "scan": {
            "schema": scan["findings_schema"],
            "sha256": scan["sha256"],
            "blake3": scan["blake3"],
            "findings": scan["findings"],
            "coverage_complete": scan["coverage"]["complete"],
        },
        "guard": {
            "manifest_sha256": guard["manifest_sha256"],
            "ledger_head": guard["ledger_head"],
            "ledger_count": guard["ledger_count"],
            "forbidden_seq": guard["forbidden_seq"],
            "forbidden_reasons": guard["forbidden_reasons"],
            "approved_seq": guard["approved_seq"],
            "approved_action_digest": guard["approved_action_digest"],
            "approved_amount_tusd8": guard["approved_amount_tusd8"],
            "dak_policy_digest": guard["dak_policy_digest"],
            "dak_head": guard["dak_head"],
            "scitt_statement_sha256": guard["scitt_approved_sha256"],
        },
        "policy": {
            "dak_policy_digest": guard["dak_policy_digest"],
            "attestation_policy": "spine-attestation-policy",
        },
    }
    unsigned = {
        "schema": "hetu-receipt/1",
        "receipt_id": "urn:uuid:35335335-3535-4353-8353-353353353353",
        "issuer": witness_pub,
        "issued_at": now,
        "body": body,
    }
    receipt = sign_receipt(unsigned, witness_priv)
    receipt_path = out_dir / "spine-receipt.json"
    atomic_write_json(receipt_path, receipt)
    digest = receipt_digest(receipt)

    witness_cli = [sys.executable, str(HETU_SUBNET / "dirgha-witness")]
    attest_path = out_dir / "spine-receipt.intoto.json"
    attest = subprocess.run(
        witness_cli
        + ["attest", "receipt", "--receipt", str(receipt_path), "--key", witness_priv, "--out", str(attest_path)],
        capture_output=True,
        text=True,
    )
    atomic_write_text(out_dir / "attest.log", attest.stdout + attest.stderr)
    if attest.returncode != 0 or not attest_path.exists():
        raise SpineError(f"dirgha-witness attest receipt failed ({attest.returncode}): {attest.stderr.strip()}")

    statement = receipt_statement(receipt)
    subject = statement["subject"][0]
    key_id = hashlib.sha256(bytes.fromhex(witness_pub)).hexdigest()
    policy = {
        "schema": "dirgha-attestation-policy/1",
        "name": "spine-attestation-policy",
        "expires": now + 86400,
        "keys": {key_id: {"label": "spine-witness", "pubkey": witness_pub}},
        "requirements": [
            {
                "id": "spine-receipt",
                "predicate_type": "https://dirgha.ai/attestation/receipt/v1",
                "signers": [key_id],
                "subjects": [{"name": subject["name"], "digest": subject["digest"]}],
                "constraints": {"max_age_s": 86400},
            }
        ],
    }
    policy_path = out_dir / "attestation-policy.json"
    atomic_write_json(policy_path, policy)
    verify = subprocess.run(
        witness_cli
        + [
            "verify",
            "--bundle",
            str(attest_path),
            "--policy",
            str(policy_path),
            "--now",
            str(now + 60),
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    atomic_write_text(out_dir / "attestation-verify.log", verify.stdout + verify.stderr)
    if verify.returncode != 0:
        raise SpineError(f"dirgha-witness verify failed ({verify.returncode}): {verify.stderr.strip()}")
    verify_result = json.loads(verify.stdout)
    atomic_write_json(out_dir / "attestation-verify.json", verify_result)
    if verify_result.get("ok") is not True:
        raise SpineError("dirgha-witness verify returned ok=false")

    leaves_hex = [
        scan["sha256"],
        guard["ledger_head"],
        guard["scitt_approved_sha256"],
        digest,
    ]
    leaves = [bytes.fromhex(value) for value in leaves_hex]
    tree = MerkleTree.from_leaves(leaves)
    root_hex = tree.root_hex()
    proof = tree.inclusion_proof(3)
    inclusion_bundle = {
        "kind": "inclusion",
        "tree_size": tree.tree_size,
        "index": 3,
        "leaf_hex": leaves_hex[3],
        "root_hex": root_hex,
        "proof": [node.hex() for node in proof],
    }
    atomic_write_json(out_dir / "leaves.json", leaves_hex)
    atomic_write_json(out_dir / "inclusion-proof.json", inclusion_bundle)
    if not verify_inclusion(leaves[3], 3, tree.tree_size, proof, root_hex):
        raise SpineError("witness: inclusion proof did not verify")
    merkle_cli = subprocess.run(
        [sys.executable, "-m", "ledger.merkle", "verify", "--bundle", str(out_dir / "inclusion-proof.json"), "--root", root_hex],
        cwd=str(HETU_SUBNET),
        capture_output=True,
        text=True,
    )
    atomic_write_text(out_dir / "merkle-verify.log", merkle_cli.stdout + merkle_cli.stderr)
    if merkle_cli.returncode != 0:
        raise SpineError(f"ledger.merkle verify failed ({merkle_cli.returncode})")

    head_priv = priv["head"]
    head_pub = pub["head"]
    verdicts_digest = blake3_hex(canonicalise({"leaves": leaves_hex, "schema": "spine.merkle-leaves/1"}))
    head = sign_head(
        {
            "netuid": 0,
            "epoch": 1,
            "tree_size": tree.tree_size,
            "root_hex": root_hex,
            "prev_head_digest": None,
            "verdicts_digest": verdicts_digest,
            "issued_at": now,
            "signer": head_pub,
        },
        head_priv,
    )
    atomic_write_json(out_dir / "epoch-head.json", head)
    if not verify_head(head, head_pub):
        raise SpineError("witness: epoch head signature did not verify")

    checkpoint = sign_checkpoint(head, head_priv)
    checkpoint = cosign_checkpoint(checkpoint, priv["checkpoint_witnesses"][0])
    checkpoint = cosign_checkpoint(checkpoint, priv["checkpoint_witnesses"][1])
    atomic_write_json(out_dir / "checkpoint.json", checkpoint)
    witness_policy = {
        "schema": "hetu-witness-policy/1",
        "eras": [
            {
                "from_epoch": 0,
                "threshold": CHECKPOINT_THRESHOLD,
                "witnesses": list(pub["checkpoint_witnesses"]),
            }
        ],
    }
    atomic_write_json(out_dir / "witness-policy.json", witness_policy)
    checkpoint_summary = verify_checkpoint(checkpoint, witness_policy, head=head, head_key=head_pub)
    atomic_write_json(out_dir / "checkpoint-verify.json", checkpoint_summary)

    trust = {
        "schema": "hetu-key-trust/1",
        "keys": [
            {
                "pubkey": witness_pub,
                "label": "spine-witness",
                "not_before": now - 3600,
                "expires_at": now + 86400,
                "revoked": False,
                "revoked_at": None,
            }
        ],
    }
    atomic_write_json(out_dir / "receipt-trust.json", trust)
    verify_info = verify_receipt_document(receipt, trust, now=now + 60, max_age_s=86400)
    store = ReceiptStore()
    ingest = store.ingest(receipt, trust, now=now + 60, max_age_s=86400)
    replay = store.ingest(receipt, trust, now=now + 60, max_age_s=86400)
    atomic_write_json(
        out_dir / "receipt-ingest.json",
        {
            "verify": verify_info,
            "ingest": ingest.as_dict(),
            "replay": replay.as_dict(),
            "store_size": len(store),
        },
    )
    if ingest.status != "accepted" or replay.status != "duplicate" or len(store) != 1:
        raise SpineError("witness: receipt store ingest/replay did not behave idempotently")

    witness_summary = {
        "schema": "spine.witness-summary/1",
        "receipt_id": receipt["receipt_id"],
        "receipt_digest": digest,
        "receipt_sha256": sha256_file(receipt_path),
        "attestation_sha256": sha256_file(attest_path),
        "attestation_key_id": key_id,
        "attestation_policy_digest": verify_result.get("policy_digest"),
        "merkle_root": root_hex,
        "merkle_tree_size": tree.tree_size,
        "leaf_index": 3,
        "leaves": leaves_hex,
        "head_digest": head["signature"]["head_digest"],
        "checkpoint_digest": checkpoint_summary["checkpoint_digest"],
        "checkpoint_witnesses": checkpoint_summary["witness_count"],
        "checkpoint_threshold": checkpoint_summary["threshold"],
        "ingest_status": ingest.status,
        "replay_status": replay.status,
    }
    atomic_write_json(out_dir / "witness-summary.json", witness_summary)
    print(
        f"  witness: receipt {digest[:16]}, attestation ok, merkle root {root_hex[:16]} "
        f"(leaf 3 of {tree.tree_size}), checkpoint {checkpoint_summary['witness_count']}/{checkpoint_summary['threshold']} witnesses"
    )


# ---------------------------------------------------------------------------
# Stage 4 — Pay spend cap (Abundance)
# ---------------------------------------------------------------------------

def stage_pay(run_dir: Path, args: argparse.Namespace) -> None:
    out_dir = run_dir / "04-pay"
    out_dir.mkdir(parents=True, exist_ok=True)
    priv, pub = ensure_keys(run_dir)
    witness = read_json(run_dir / "03-witness" / "witness-summary.json")
    guard = read_json(run_dir / "02-guard" / "guard-summary.json")
    tsx = ABUNDANCE_REPO / "node_modules" / ".bin" / "tsx"
    if not tsx.exists():
        raise SpineError(f"tsx not installed at {tsx}; run `npm ci` in {ABUNDANCE_REPO}")
    key_path = run_dir / "keys" / "pay-key.pem"
    key_path.write_text(priv["pay_pem"], encoding="utf-8")
    os.chmod(key_path, 0o600)
    env = dict(os.environ)
    env.update(
        {
            "ABUNDANCE_REPO": str(ABUNDANCE_REPO),
            "SPINE_OUT": str(out_dir),
            "SPINE_PAY_KEY_PEM": str(key_path),
            "SPINE_WITNESS_RECEIPT_DIGEST": witness["receipt_digest"],
            "SPINE_GUARD_ACTION_DIGEST": guard["approved_action_digest"],
            "SPINE_APPROVED_AMOUNT_TUSD8": str(guard["approved_amount_tusd8"]),
        }
    )
    if args.pay_crash_after:
        env["SPINE_CRASH_AFTER"] = str(args.pay_crash_after)
    cmd = [
        str(tsx),
        "--tsconfig",
        "tsconfig.runtime.json",
        str(HERE / "adapters" / "abundance_spend.ts"),
    ]
    result = subprocess.run(cmd, cwd=str(ABUNDANCE_REPO), env=env, capture_output=True, text=True)
    atomic_write_text(out_dir / "pay.log", "$ " + " ".join(cmd) + "\n" + result.stdout + result.stderr)
    if result.returncode != 0:
        raise SpineError(
            f"abundance spend adapter exited {result.returncode}; see {out_dir / 'pay.log'}"
        )
    receipt = read_json(out_dir / "spend-receipt.json")
    decisions = read_json(out_dir / "spend-decisions.json")
    if receipt["public_key_pem"].strip() != pub["pay_pem"].strip():
        raise SpineError("pay: spend receipt public key does not match the run's pay key")
    if decisions["settled_count"] != 2 or decisions["blocked_count"] != 3:
        raise SpineError(
            f"pay: expected 2 settled and 3 blocked, got {decisions['settled_count']} and {decisions['blocked_count']}"
        )
    print(
        f"  pay: {decisions['settled_count']} settled ({decisions['settled_total_micro'] / 1e6:.2f} tUSD8), "
        f"{decisions['blocked_count']} blocked; daily spent {decisions['daily_spent_micro'] / 1e6:.2f} tUSD8"
    )


# ---------------------------------------------------------------------------
# Stage 5 — offline verify
# ---------------------------------------------------------------------------

def stage_verify(run_dir: Path, args: argparse.Namespace) -> None:
    import verify_spine

    report = verify_spine.verify_run(run_dir, now=args.now + 60)
    out_dir = run_dir / "05-verify"
    out_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_json(out_dir / "verify-report.json", report.to_dict())
    atomic_write_text(out_dir / "verify.log", report.render() + "\n")
    print(report.render())
    if not report.ok:
        raise SpineError("offline verification failed: " + ", ".join(report.failed_names()))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

STAGE_FUNCS = {
    "scan": stage_scan,
    "guard": stage_guard,
    "witness": stage_witness,
    "pay": stage_pay,
    "verify": stage_verify,
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dirgha end-to-end spine demo")
    parser.add_argument("--run", required=True, type=Path, help="run directory for artifacts")
    parser.add_argument("--resume", action="store_true", help="continue a run directory left by a crash")
    parser.add_argument("--now", type=int, default=SPINE_NOW, help="pinned clock in Unix seconds")
    parser.add_argument("--crash-before-state", choices=STAGES, default=None)
    parser.add_argument("--crash-after-state", choices=STAGES, default=None)
    parser.add_argument("--pay-crash-after", type=int, default=0)
    parser.add_argument("--fresh", action="store_true", help="delete an existing run directory first")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    run_dir: Path = args.run.resolve()
    if args.fresh and run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    ensure_keys(run_dir)
    state = load_state(run_dir)
    print(f"spine run: {run_dir}")
    print(f"  repos: arniko={ARNIKO_REPO} lokahi={LOKAHI_REPO} abundance={ABUNDANCE_REPO} hetu={HETU_ROOT}")
    try:
        for stage in STAGES:
            record = state["stages"].get(stage, {})
            if args.resume and record.get("status") == "complete" and stage_artifacts_present(run_dir, stage):
                print(f"[skip] {stage}: already complete (attempt {record.get('attempts', 1)})")
                continue
            attempts = int(record.get("attempts", 0)) + 1
            state["stages"][stage] = {
                "status": "running",
                "attempts": attempts,
                "started_at": int(time.time()),
            }
            save_state(run_dir, state)
            print(f"[stage] {stage} (attempt {attempts})")
            started = time.time()
            STAGE_FUNCS[stage](run_dir, args)
            if args.crash_before_state == stage:
                print(f"[chaos] SIGKILL before state update after {stage}")
                sys.stdout.flush()
                os.kill(os.getpid(), signal.SIGKILL)
            state["stages"][stage] = {
                "status": "complete",
                "attempts": attempts,
                "completed_at": int(time.time()),
                "duration_ms": int((time.time() - started) * 1000),
            }
            save_state(run_dir, state)
            if args.crash_after_state == stage:
                print(f"[chaos] SIGKILL after state update after {stage}")
                sys.stdout.flush()
                os.kill(os.getpid(), signal.SIGKILL)
    except SpineError as exc:
        print(f"SPINE FAILED: {exc}", file=sys.stderr)
        return 1
    print("SPINE COMPLETE — every stage ran and the offline verifier passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
