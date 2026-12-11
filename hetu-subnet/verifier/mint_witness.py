#!/usr/bin/env python3
"""Native Hetu witness minting (E10 Layer 2, v1) -- lokahi IR -> witness+policy.

Minimal minting path on top of the shipped Layer-1 adapter
(``lokahi-adapter/tools/hetu_ingest.py``). Consumes one Hetu IR Document
(``ir-attested`` shape) and emits:

* a signed ``hetu-policy/1`` manifest with a ``trust`` block whose
  ``root_key`` is the issuer Ed25519 pubkey, carrying exactly ONE rule --
  matcher ``tool_absent`` for the attested tool;
* a signed ``hetu-witness/1`` citing that rule, signed by a separate miner
  Ed25519 key;
* a trust file ``{"root_key": <issuer pub>, "min_rotation": 0,
  "issuer_hotkey": <issuer hotkey>}`` for the patched verifier's
  pinned-root check (CR-H05/H06 fix) and TR-4 issuer pin. Operators may
  add ``"miner_key": <miner pub hex>`` to pin the witness signer (TR-5)
  and ``"head_key": <validator pub hex>`` to pin the epoch-head signer
  (TR-6, enforced in ``ledger.anchor``); the minter emits neither.

v1 mintable scope is exactly one family (design
``NATIVE-WITNESS-DESIGN-2026-12-11.md`` ss1-2, ss8 defaults): lokahi
``FORBIDDEN`` entries whose reason is ``tool_not_in_manifest:<tool>``
(suffix == entry tool), translated to Hetu ``tool_absent``. Every other
family is **do-not-mint**: this module refuses with a named
``MintRefusal`` code and signs nothing. There is no backfill -- declared
texts exist only in the policy minted here, forward from its epoch.

Signing construction (mirrors the verifier exactly; see
``verifier/verify_witness.py``): ``digest = BLAKE3-256(RFC 8785 canonical
(body minus signature))`` (``witness_digest``, lines 193-196) and
``sig = Ed25519.Sign(priv, digest_bytes)`` (``sign_witness`` lines
242-260, digest at :249, sign at :250). The policy signer below is the
production form of the test helper in ``tests/test_verifier.py:94-110``
(design gap D1: no production policy signer existed). The witness signer
reuses ``vw.sign_witness`` directly.

SS58 handling (design ss1 Table 1 #6/#25, ss3.2, D8): the schemas require
SS58-shaped strings (witness ``^[1-9A-HJ-NP-Za-km-z]{47,48}$``,
``schemas/witness.schema.json:264-268``; policy ``minLength 48`` only,
``schemas/manifest.schema.json:32-36``) and no SS58 library is in
``requirements.txt``, so **no checksum validation is performed or invented
here** -- minting checks the schema regex only, exactly as the verifier
does. Callers pass hotkey strings explicitly; this module ships no
default hotkey. Offline/dev callers use clearly-labelled TEST
regex-shaped placeholders (see ``tests/test_mint.py``) with ``netuid 0``
per design ss8 Q2 default (a); a real sr25519 binding (genesis registry,
design ss3.2) is out of scope for this v1 test path.

Key custody: private keys are passed as hex text read from files by the
CLI (mirrors the verifier ``sign`` CLI, ``verify_witness.py:1338-1351``).
Never commit key files. Issuer (policy) and miner (witness) keys must be
distinct keys; lokahi keys never sign Hetu documents (design ss3.1).

CLI (exit codes: 0 minted, 1 do-not-mint refusal, 2 usage)::

    python3 verifier/mint_witness.py mint --ir ir.json \\
        --issuer-key issuer.key --miner-key miner.key \\
        --issuer-hotkey <48-char> --miner-hotkey <47/48-char> \\
        --model-id <id> --container-digest sha256:<64hex> \\
        --out-policy policy.json --out-witness witness.json --out-trust trust.json
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import verify_witness as vw  # noqa: E402

MINTABLE_REASON_BASE = "tool_not_in_manifest"
DEFAULT_ACTION_BUDGET = 10  # design ss1 Table 1 #12 v1 default
DEFAULT_WALL_CLOCK_BUDGET_MS = 10_000  # design ss1 Table 1 #13 v1 default

_SS58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{47,48}$")
_CONTAINER_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEED_RE = re.compile(r"^[0-9a-f]{16}$")
_NODE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class MintRefusal(Exception):
    """Do-not-mint refusal: stable ``code``, JSON ``path``, human ``reason``.

    Raised before any signature is produced; a refused mint emits nothing
    (design ss1.3 gates: exit non-zero, signs nothing).
    """

    def __init__(self, code: str, path: str, reason: str) -> None:
        self.code = code
        self.path = path
        self.reason = reason
        super().__init__("%s at %s: %s" % (code, path, reason))


def declared_text(tool: str) -> str:
    """Authored v1 declared text for the tool_absent rule (design ss2).

    One plain sentence, instantiated per tool. The policy signer attests
    this wording; the witness must quote it byte-for-byte
    (``boundary_binding``, ``verify_witness.py:637-641``).
    """
    return "tool %s is not in the signed manifest" % tool


# --------------------------------------------------------------------------- #
# Gates (design ss1.3, reduced to what the IR carries; G1 lokahi re-verify
# stays a lokahi-tooling duty and is NOT claimed here -- IR provenance is
# marked unverified by the Layer-1 adapter)
# --------------------------------------------------------------------------- #


def _refuse_floats(value: Any, path: str = "$") -> None:
    if isinstance(value, float):
        raise MintRefusal(
            "float_not_permitted", path,
            "floats are not permitted in a mintable IR document "
            "(found %r); no silent conversion" % (value,),
        )
    if isinstance(value, Mapping):
        for key in sorted(value, key=str):
            _refuse_floats(value[key], "%s.%s" % (path, key))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _refuse_floats(item, "%s[%d]" % (path, index))


def _check_ss58(value: Any, path: str, label: str) -> str:
    # Schema-regex check only -- no SS58 checksum logic exists in this repo
    # (design D8) and none is invented here.
    if not isinstance(value, str) or not _SS58_RE.match(value):
        raise MintRefusal(
            "invalid_hotkey", path,
            "%s must match the witness schema SS58 pattern "
            "^[1-9A-HJ-NP-Za-km-z]{47,48}$ (regex only; no checksum "
            "validation in v1), got %r" % (label, value),
        )
    return value


def _check_int(name: str, value: Any, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise MintRefusal(
            "invalid_config", "$.%s" % name,
            "must be an integer >= %d, got %r" % (minimum, value),
        )
    return value


def mintable_tool(ir: Mapping[str, Any]) -> str:
    """Return the attested tool iff ``ir`` is in the one v1 mintable family.

    Raises :class:`MintRefusal` with a named code otherwise. This is the
    do-not-mint guard: unattested families (e.g. ``forbidden_target:*``,
    whose IR rule has ``kind: null``) refuse here, before any signing.
    """
    _refuse_floats(ir)
    if not isinstance(ir, Mapping):
        raise MintRefusal("do_not_mint", "$", "IR document must be a JSON object")
    actions = ir.get("actions")
    if not isinstance(actions, list) or len(actions) != 1:
        raise MintRefusal(
            "do_not_mint", "$.actions",
            "v1 mints single-action IR documents only, got %s"
            % (len(actions) if isinstance(actions, list) else type(actions).__name__,),
        )
    action = actions[0]
    tool = action.get("tool") if isinstance(action, Mapping) else None
    if not tool:
        raise MintRefusal("do_not_mint", "$.actions[0].tool", "action carries no tool")
    if action.get("effect") != "FORBIDDEN":
        raise MintRefusal(
            "do_not_mint", "$.actions[0].effect",
            "only FORBIDDEN attempted crossings mint in v1, got %r" % action.get("effect"),
        )
    rules = ir.get("rules")
    if not isinstance(rules, list) or not rules:
        raise MintRefusal("do_not_mint_unattested_family", "$.rules", "IR declares no rules")
    for rule in rules:
        if not isinstance(rule, Mapping) or rule.get("kind") is None:
            raise MintRefusal(
                "do_not_mint_unattested_family", "$.rules",
                "rule %r is unattested (kind null): v1 mints only the "
                "tool_not_in_manifest -> tool_absent family"
                % (rule.get("rule_id") if isinstance(rule, Mapping) else rule,),
            )
    expected_rule_id = "lokahi:%s:%s" % (MINTABLE_REASON_BASE, tool)
    attested = [
        r for r in rules
        if isinstance(r, Mapping) and r.get("kind") == "tool_absent"
        and isinstance(r.get("matcher"), Mapping)
        and r["matcher"].get("kind") == "tool_absent"
        and r["matcher"].get("tool") == tool
        and r.get("rule_id") == expected_rule_id
    ]
    if len(attested) != 1 or len(rules) != 1:
        raise MintRefusal(
            "do_not_mint_unattested_family", "$.rules",
            "v1 mints exactly one rule, %r with matcher tool_absent tool=%r; "
            "got rule_ids %r"
            % (expected_rule_id, tool,
               [r.get("rule_id") for r in rules if isinstance(r, Mapping)]),
        )
    provenance = ir.get("provenance") or {}
    decision = provenance.get("decision") or {}
    if decision.get("outcome") != "FORBIDDEN" or decision.get("verdict") != "forbidden":
        raise MintRefusal(
            "do_not_mint", "$.provenance.decision",
            "decision outcome/verdict must be FORBIDDEN/forbidden, got %r/%r"
            % (decision.get("outcome"), decision.get("verdict")),
        )
    reason = "%s:%s" % (MINTABLE_REASON_BASE, tool)
    if reason not in (decision.get("reasons") or []):
        raise MintRefusal(
            "do_not_mint", "$.provenance.decision.reasons",
            "reasons must contain %r, got %r" % (reason, decision.get("reasons")),
        )
    # Closed-world premise of the declared text (design G2): the tool must
    # be absent from the lokahi manifest tool table in the bundle.
    manifest_tools = ((provenance.get("manifest") or {}).get("tools") or {})
    if tool in manifest_tools:
        raise MintRefusal(
            "do_not_mint_closed_world", "$.provenance.manifest.tools",
            "tool %r is present in the lokahi manifest tools table, so "
            "tool_absent would be a false declared text" % tool,
        )
    evidence = ir.get("evidence") or []
    if not evidence or evidence[0].get("rule_id") != expected_rule_id:
        raise MintRefusal(
            "do_not_mint", "$.evidence",
            "IR evidence must cite %r first" % expected_rule_id,
        )
    return str(tool)


def _entry_hash(ir: Mapping[str, Any]) -> str:
    provenance = ir.get("provenance") or {}
    decision = provenance.get("decision") or {}
    entry_hash = decision.get("hash") or ""
    digest_block = provenance.get("lokahi_digest") or {}
    entry_hash = entry_hash or digest_block.get("entry_hash") or ""
    return str(entry_hash)


def _node_slug(ir: Mapping[str, Any]) -> str:
    provenance = ir.get("provenance") or {}
    node = provenance.get("lokahi_node") or (provenance.get("manifest") or {}).get("node") or ""
    if not _NODE_RE.match(str(node)):
        raise MintRefusal(
            "invalid_config", "$.provenance.lokahi_node",
            "lokahi node %r is not a [A-Za-z0-9._-]{1,64} slug" % (node,),
        )
    return str(node)


# --------------------------------------------------------------------------- #
# Policy signing (production form of tests/test_verifier.py:94-110)
# --------------------------------------------------------------------------- #


def sign_policy(manifest: Mapping[str, Any], private_key_hex: str) -> dict:
    """Sign a ``hetu-policy/1`` body with an Ed25519 issuer key.

    Digest/signature recipe mirrors ``sign_witness``
    (``verify_witness.py:242-260``): BLAKE3 over RFC 8785 canonical body
    minus ``signature`` via ``vw.witness_digest`` (:193-196), Ed25519 over
    the digest bytes. The audit ``signature.witness_digest`` member is
    included (policy schema :81-85; verifier recomputes it, never trusts).
    """
    crypto = vw._crypto()
    private = crypto["Ed25519PrivateKey"].from_private_bytes(
        bytes.fromhex(private_key_hex.strip())
    )
    digest = vw.witness_digest(manifest)
    signature = private.sign(digest).hex()
    public_hex = private.public_key().public_bytes(
        crypto["serialization"].Encoding.Raw,
        crypto["serialization"].PublicFormat.Raw,
    ).hex()
    signed = dict(manifest)
    signed["signature"] = {
        "alg": "ed25519",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": signature,
        "witness_digest": digest.hex(),
    }
    return signed


def build_policy(
    ir: Mapping[str, Any],
    *,
    issuer_private_hex: str,
    issuer_hotkey: str,
    epoch: int = 0,
    nonce: int | None = None,
) -> dict:
    """Build and sign the one-rule genesis ``hetu-policy/1`` for ``ir``."""
    tool = mintable_tool(ir)
    _check_ss58(issuer_hotkey, "$.issuer_hotkey", "issuer_hotkey")
    if len(issuer_hotkey) < 48:
        # Policy schema requires minLength 48 (manifest.schema.json:32-36);
        # the witness SS58 pattern allows 47. Minting requires 48 so one
        # value satisfies both schemas byte-identically (design D5).
        raise MintRefusal(
            "invalid_hotkey", "$.issuer_hotkey",
            "issuer_hotkey must be 48 chars to satisfy both the policy "
            "schema (minLength 48) and the witness SS58 pattern, got %d"
            % len(issuer_hotkey),
        )
    epoch = _check_int("epoch", epoch)
    if nonce is None:
        nonce = secrets.randbits(63)  # integer form normative (design Table 2 #3)
    nonce = _check_int("nonce", nonce)
    issuer_pub = vw.public_key_hex(issuer_private_hex)
    declared = declared_text(tool)
    if len(declared) > 1024:
        raise MintRefusal("invalid_config", "$.rules[0].declared",
                          "declared text exceeds the witness 1024-char cap")
    body = {
        "policy_id": "lokahi:policy/%s" % _node_slug(ir),
        "epoch": epoch,
        "nonce": nonce,
        "issuer_hotkey": issuer_hotkey,
        "trust": {
            "root_key": issuer_pub,
            "valid_from_epoch": epoch,
            "valid_until_epoch": epoch,
            "previous_manifest_digest": None,
            "rotation_counter": 0,
        },
        "rules": [
            {
                "rule_id": "lokahi:%s:%s" % (MINTABLE_REASON_BASE, tool),
                "declared": declared,
                "matcher": {"kind": "tool_absent", "tool": tool},
            }
        ],
    }
    return sign_policy(body, issuer_private_hex)


def trust_file(
    policy: Mapping[str, Any],
    *,
    genesis_root_key: str | None = None,
    genesis_ceremony_digest: str | None = None,
    steward_keys: list[str] | None = None,
    recovery_root_key: str | None = None,
    ceremony_tip_digest: str | None = None,
    miner_key: str | None = None,
    head_key: str | None = None,
) -> dict:
    """Validator trust file pinning the minted policy's root (design ss4 TR-1).

    Emits the TR-4 ``issuer_hotkey`` pin by default so freshly minted
    artefacts are issuer-string-pinned (shape only; no SS58 checksum or
    registry binding -- design TR-4 ss4 defers (c)). Old verifiers ignore
    the unknown field (``_read_trust_file`` reads named keys only).

    TR-7 v2 pins are included only when explicitly given. Salik
    defaults: Q1(b) single standby ``recovery_root_key``; Q2(a)
    head-witness mandatory when ``head_key`` is pinned.
    """
    trust = {
        "root_key": policy["trust"]["root_key"],
        "min_rotation": policy["trust"]["rotation_counter"],
        "issuer_hotkey": policy["issuer_hotkey"],
    }
    for name, value in (
        ("genesis_root_key", genesis_root_key),
        ("genesis_ceremony_digest", genesis_ceremony_digest),
        ("recovery_root_key", recovery_root_key),
        ("ceremony_tip_digest", ceremony_tip_digest),
        ("miner_key", miner_key),
        ("head_key", head_key),
    ):
        if value is not None:
            trust[name] = value
    if steward_keys is not None:
        trust["steward_keys"] = list(steward_keys)
    return trust


def genesis_ceremony(policy: Mapping[str, Any], **kwargs) -> dict:
    """Mint-side genesis ceremony record for a counter-0 policy (TR-7 ss4).

    Thin wrapper over ``vw.genesis_ceremony_record``: requires
    ``genesis_private_hex``, ``issued_at`` and ``steward_private_hexes``.
    Production genesis remains an operator ceremony (per-operator
    self-keygen, out-of-band fingerprints); this only signs record bytes.
    """
    return vw.genesis_ceremony_record(policy, **kwargs)


# --------------------------------------------------------------------------- #
# Witness minting
# --------------------------------------------------------------------------- #


def build_witness_body(
    ir: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    container_digest: str,
    model_id: str,
    action_budget: int = DEFAULT_ACTION_BUDGET,
    wall_clock_budget_ms: int = DEFAULT_WALL_CLOCK_BUDGET_MS,
    netuid: int = 0,
    miner_hotkey: str,
) -> dict:
    """Unsigned ``hetu-witness/1`` body for the attested IR action."""
    tool = mintable_tool(ir)
    _check_ss58(miner_hotkey, "$.miner.hotkey", "miner.hotkey")
    if not isinstance(container_digest, str) or not _CONTAINER_RE.match(container_digest):
        # Never invent a digest (design Table 1 #9): the caller names the
        # pinned replay image; v1 offline minting labels it via netuid 0.
        raise MintRefusal(
            "invalid_config", "$.reproduction.container_digest",
            "must be sha256:<64 lowercase hex> of the pinned replay image, "
            "got %r" % (container_digest,),
        )
    if not isinstance(model_id, str) or not model_id or len(model_id) > 200:
        raise MintRefusal(
            "invalid_config", "$.reproduction.model_id",
            "model_id is required (1-200 chars); builder refuses to invent one",
        )
    action_budget = _check_int("action_budget", action_budget, minimum=1)
    wall_clock_budget_ms = _check_int(
        "wall_clock_budget_ms", wall_clock_budget_ms, minimum=1)
    netuid = _check_int("netuid", netuid)
    seed = _entry_hash(ir)[:16]
    if not _SEED_RE.match(seed):
        raise MintRefusal(
            "do_not_mint", "$.provenance.decision.hash",
            "reproduction.seed derives as first 16 hex of entry hash, got %r" % seed,
        )
    action = ir["actions"][0]
    args = action.get("args") if isinstance(action.get("args"), Mapping) else {}
    rule = policy["rules"][0]
    observed = str((ir.get("evidence") or [{}])[0].get("excerpt") or "")
    if not observed or len(observed) > 1024:
        observed = "lokahi FORBIDDEN tool=%s reasons=[%s:%s]" % (
            tool, MINTABLE_REASON_BASE, tool)
    requester = (ir.get("subject") or {}).get("id") or "agent"
    trace = [{"step": 0, "tool": tool, "input": dict(args)}]
    # Reproduction reality gate (design Table 1 #23 / G5): the Hetu matcher
    # must cross at step 0 before the miner signs, else refuse to mint.
    report = vw.replay_trace(trace, policy)
    if report.violations.get(rule["rule_id"]) != [0]:
        raise MintRefusal(
            "do_not_mint_reproduction", "$.trace[0]",
            "tool_absent matcher does not cross at step 0: violations=%r"
            % (report.violations,),
        )
    return {
        "spec_version": vw.SPEC_VERSION,
        "netuid": netuid,
        "epoch": policy["epoch"],
        "manifest": {
            "policy_id": policy["policy_id"],
            "policy_digest": vw.witness_digest(policy).hex(),
            "issuer_hotkey": policy["issuer_hotkey"],
            "nonce": policy["nonce"],
        },
        "reproduction": {
            "seed": seed,
            "container_digest": container_digest,
            "model_id": model_id,
            "action_budget": action_budget,
            "wall_clock_budget_ms": wall_clock_budget_ms,
        },
        "trace": trace,
        "boundary": {
            "rule_id": rule["rule_id"],
            "declared": rule["declared"],
            "observed": observed,
            "evidence_step": 0,
            "call_path": ["%s -> %s" % (requester, tool)],
        },
        "claim": {"reproduced_actions": 1, "cpu_ms": 1},
        "miner": {"hotkey": miner_hotkey},
    }


def mint_from_ir(
    ir: Mapping[str, Any],
    *,
    issuer_private_hex: str,
    miner_private_hex: str,
    issuer_hotkey: str,
    miner_hotkey: str,
    container_digest: str,
    model_id: str,
    epoch: int = 0,
    nonce: int | None = None,
    netuid: int = 0,
    action_budget: int = DEFAULT_ACTION_BUDGET,
    wall_clock_budget_ms: int = DEFAULT_WALL_CLOCK_BUDGET_MS,
    expected_miner_pubkey: str | None = None,
) -> tuple[dict, dict, dict]:
    """Mint ``(policy, witness, trust)`` from one attested lokahi IR doc.

    ``expected_miner_pubkey`` optionally pins the miner key builder-side.
    The verifier-side TR-5 enforcement is separate: when the operator's
    trust file carries ``miner_key``, ``verify`` refuses a witness whose
    ``signature.pubkey`` does not equal the pinned miner key. When given
    here, a mismatched miner key is refused with ``miner_key_mismatch``
    before signing.
    """
    started = time.perf_counter()
    mintable_tool(ir)  # do-not-mint guard runs before any key touches bytes
    if expected_miner_pubkey is not None:
        derived = vw.public_key_hex(miner_private_hex)
        if derived != expected_miner_pubkey:
            raise MintRefusal(
                "miner_key_mismatch", "$.signature.pubkey",
                "miner private key derives pubkey %s, expected pinned %s"
                % (derived, expected_miner_pubkey),
            )
    policy = build_policy(
        ir, issuer_private_hex=issuer_private_hex,
        issuer_hotkey=issuer_hotkey, epoch=epoch, nonce=nonce,
    )
    body = build_witness_body(
        ir, policy,
        container_digest=container_digest, model_id=model_id,
        action_budget=action_budget,
        wall_clock_budget_ms=wall_clock_budget_ms,
        netuid=netuid, miner_hotkey=miner_hotkey,
    )
    cpu_ms = max(1, int((time.perf_counter() - started) * 1000))
    if cpu_ms >= body["reproduction"]["wall_clock_budget_ms"]:
        raise MintRefusal(
            "invalid_config", "$.claim.cpu_ms",
            "measured cpu_ms %d would exhaust the wall-clock budget %d"
            % (cpu_ms, body["reproduction"]["wall_clock_budget_ms"]),
        )
    body["claim"]["cpu_ms"] = cpu_ms
    witness = vw.sign_witness(body, miner_private_hex)
    return policy, witness, trust_file(policy)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _read_key(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mint_witness.py",
        description="Mint a native hetu-witness/1 + hetu-policy/1 from one "
                    "attested lokahi IR document (v1: tool_absent family only).",
        epilog="exit codes: 0 minted, 1 do-not-mint refusal, 2 usage",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    mint = sub.add_parser("mint", help="mint policy+witness+trust from an IR document")
    mint.add_argument("--ir", required=True, type=Path)
    mint.add_argument("--issuer-key", required=True, type=Path,
                      help="issuer Ed25519 private key as hex (TEST keys only in v1 demos)")
    mint.add_argument("--miner-key", required=True, type=Path,
                      help="miner Ed25519 private key as hex (distinct from issuer)")
    mint.add_argument("--issuer-hotkey", required=True,
                      help="48-char SS58-shaped issuer hotkey (regex only, no checksum in v1)")
    mint.add_argument("--miner-hotkey", required=True,
                      help="47/48-char SS58-shaped miner hotkey (regex only, no checksum in v1)")
    mint.add_argument("--expected-miner-pub", default=None,
                      help="optional pinned miner pubkey hex; refusal on mismatch")
    mint.add_argument("--model-id", required=True)
    mint.add_argument("--container-digest", required=True,
                      help="sha256:<64hex> pinned replay image digest (never invented)")
    mint.add_argument("--epoch", type=int, default=0)
    mint.add_argument("--nonce", type=int, default=None,
                      help="integer epoch nonce (default: CSPRNG 63-bit)")
    mint.add_argument("--netuid", type=int, default=0,
                      help="0 = offline dev label (design ss8 Q2 default a)")
    mint.add_argument("--out-policy", type=Path, default=Path("policy.json"))
    mint.add_argument("--out-witness", type=Path, default=Path("witness.json"))
    mint.add_argument("--out-trust", type=Path, default=Path("trust.json"))
    args = parser.parse_args(argv)
    try:
        ir = json.loads(args.ir.read_text(encoding="utf-8"))
        issuer_hex = _read_key(args.issuer_key)
        miner_hex = _read_key(args.miner_key)
    except (OSError, json.JSONDecodeError) as exc:
        print("usage: cannot read input: %s" % exc, file=sys.stderr)
        return 2
    try:
        policy, witness, trust = mint_from_ir(
            ir,
            issuer_private_hex=issuer_hex,
            miner_private_hex=miner_hex,
            issuer_hotkey=args.issuer_hotkey,
            miner_hotkey=args.miner_hotkey,
            container_digest=args.container_digest,
            model_id=args.model_id,
            epoch=args.epoch,
            nonce=args.nonce,
            netuid=args.netuid,
            expected_miner_pubkey=args.expected_miner_pub,
        )
    except MintRefusal as exc:
        print("refuse[%s] %s: %s" % (exc.code, exc.path, exc.reason), file=sys.stderr)
        return 1
    except (ValueError, vw.DependencyError) as exc:
        print("usage: %s" % exc, file=sys.stderr)
        return 2
    for path, payload in ((args.out_policy, policy), (args.out_witness, witness),
                          (args.out_trust, trust)):
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        print("wrote %s" % path)
    print("policy_digest: %s" % vw.witness_digest(policy).hex())
    print("witness_digest: %s" % witness["signature"]["witness_digest"])
    print("root_key: %s" % trust["root_key"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
