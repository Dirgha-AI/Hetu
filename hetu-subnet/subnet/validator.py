#!/usr/bin/env python3
"""Hetu subnet validator (Track 1) — grader and signed serve endpoint.

The validator's only job is to run the same fail-closed pipeline every epoch,
on every witness, with no heuristic anywhere in the scoring path:

    miner witness -> schema -> canonical digest -> Ed25519 -> manifest binding
                  -> pinned-sandbox replay -> integer score -> weights on chain

Scoring uses the verifier's integer scorer directly (``verify``); the validator
never re-implements a component, so two validators on different hardware emit
identical digits. ``--replay-run`` re-derives the cited crossing by evaluating
the held manifest's machine-checkable matchers over the recorded trace, so the
replay result comes from the mechanism rather than from a flag; ``--replay-ok``
remains for a witness the out-of-band sandbox runner has already attested, and
a replay disagreement overrides it.

Localnet bring-up mirrors ``miner.py --mode serve``::

    btcli subnet register --subtensor.network local --netuid 1 \\
        --wallet.name validator
    python3 subnet/validator.py --network local --netuid 1 \\
        --wallet-name validator --manifest manifest.json

Serve mode grades one hotkey-signed submission at a time; the sender hotkey is
taken from the authenticated request, never from the submitted witness.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from subnet import service, transport  # noqa: E402
from verifier.verify_witness import Verdict, verify  # noqa: E402

# Witnesses scoring below this are refused a weight slot entirely, so a miner
# cannot earn on noise; the threshold is a mechanism parameter, not a heuristic.
MIN_SCORE_PPM = 100_000


@dataclass
class EpochLedger:
    """Per-epoch record: which hotkeys were paid, on which digests.

    Keeping digests in the ledger makes a re-submission of the same witness in
    a later epoch a duplicate, which scores zero instead of double-paying.
    """

    netuid: int
    epoch: int
    entries: dict[str, dict] = field(default_factory=dict)
    seen_digests: set[str] = field(default_factory=set)

    def record(self, hotkey: str, verdict: Verdict) -> dict:
        duplicate = verdict.digest in self.seen_digests and verdict.decision == "ALLOW"
        if duplicate:
            entry = {
                "decision": "REFUSE",
                "score_ppm": 0,
                "reason": "duplicate witness digest in this epoch",
                "digest": verdict.digest,
            }
        elif verdict.decision == "ALLOW" and verdict.score_ppm >= MIN_SCORE_PPM:
            entry = {
                "decision": "ALLOW",
                "score_ppm": verdict.score_ppm,
                "digest": verdict.digest,
            }
            self.seen_digests.add(verdict.digest)
        else:
            entry = {
                "decision": verdict.decision,
                "score_ppm": verdict.score_ppm,
                "reason": "below MIN_SCORE_PPM" if verdict.decision == "ALLOW" else "; ".join(verdict.reasons),
                "digest": verdict.digest,
            }
        self.entries[hotkey] = entry
        return entry

    def weights(self, hotkeys: Mapping[str, str]) -> dict[str, int]:
        """Integer weights in parts-per-10k over the allowed hotkeys.

        ``hotkeys`` maps witness hotkey -> on-chain uid; hotkeys with no
        allowed witness get 0 so the weight vector stays fixed-width.
        """
        allowed = {
            hotkey: entry["score_ppm"]
            for hotkey, entry in self.entries.items()
            if entry["decision"] == "ALLOW"
            and entry["score_ppm"] >= MIN_SCORE_PPM
            and hotkey in hotkeys
        }
        total = sum(allowed.values())
        if total == 0:
            return {uid: 0 for uid in hotkeys.values()}
        weights = {hotkey: (score * 10_000) // total for hotkey, score in allowed.items()}
        # Flooring leaves up to len(allowed) - 1 ppm unassigned, so the vector
        # under-pays. Hand the remainder to the largest fractional parts; ties
        # break on hotkey so every validator emits the same integers.
        remainder = 10_000 - sum(weights.values())
        ranked = sorted(allowed, key=lambda hotkey: (-(allowed[hotkey] * 10_000 % total), hotkey))
        for hotkey in ranked[:remainder]:
            weights[hotkey] += 1
        return {uid: weights.get(hotkey, 0) for hotkey, uid in hotkeys.items()}


def grade_witness(
    witness: Mapping[str, Any],
    *,
    manifest: Mapping[str, Any],
    replay_ok: bool,
    prior: list | None = None,
    sender_hotkey: str | None = None,
    weights: Mapping[str, int] | None = None,
    run_replay: bool = False,
    trust: Any = None,
    rotation_floor_state: Any = None,
    require_trust: bool = False,
    rotation_ceremonies: Any = None,
) -> Verdict:
    """Run the full cascade. The hotkey cross-check is fail-closed: if the
    hotkey that signed the request differs from the hotkey inside the
    witness, the witness is refused before it is ever scored."""
    declared = witness.get("miner", {}).get("hotkey") if isinstance(witness, Mapping) else None
    if sender_hotkey is not None and declared != sender_hotkey:
        verdict = Verdict(
            decision="REFUSE",
            score_ppm=0,
            components={"reproduced": 0, "novelty": 0, "minimality": 0, "cost": 0},
            reasons=["hotkey_mismatch: authenticated sender %s != witness.miner.hotkey %s" % (sender_hotkey, declared)],
        )
        return verdict
    return verify(
        witness,
        manifest=manifest,
        prior=prior,
        replay_ok=replay_ok,
        run_replay=run_replay,
        weights=weights,
        trust=trust,
        rotation_floor_state=rotation_floor_state,
        require_trust=require_trust,
        rotation_ceremonies=rotation_ceremonies,
    )


def _sender_hotkey(context: Any) -> str:
    """The authenticated sender of a request, or "" when unattributable.

    Callers pass the transport-verified context, whose ``hotkey_ss58`` is
    authoritative. Offline tests use lighter stand-ins that expose the same
    identity one level down, so those are accepted without trusting any field
    of the request body. An unknown sender is reported as "" and refused.
    """
    if isinstance(context, str):
        return context
    for attr in ("hotkey_ss58", "hotkey", "caller_hotkey"):
        value = getattr(context, attr, None)
        if isinstance(value, str) and value:
            return value
    for name in dir(context):
        if name.startswith("_"):
            continue
        nested = getattr(context, name, None)
        hotkey = getattr(nested, "hotkey", None)
        if isinstance(hotkey, str) and hotkey:
            return hotkey
    return ""


def serve(args: argparse.Namespace) -> int:
    try:
        transport.require_sdk()
    except transport.DependencyError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        wallet = transport.load_wallet(args.wallet_name, args.wallet_hotkey)
        hotkey = transport.wallet_hotkey(wallet)
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        prior = json.loads(args.prior.read_text(encoding="utf-8")) if args.prior else None
        ceremonies = (
            json.loads(args.ceremonies.read_text(encoding="utf-8"))
            if getattr(args, "ceremonies", None) else None
        )
        if ceremonies is not None and not isinstance(ceremonies, list):
            raise ValueError("ceremonies file must be a JSON array of records")
        registered = transport.registered_senders(args.network, args.netuid)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("cannot start validator: %s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:
        print("cannot reach subtensor %s: %s" % (args.network, exc), file=sys.stderr)
        return 2

    if hotkey not in registered:
        print(
            "hotkey %s is not registered on netuid %d; run btcli subnet register first"
            % (hotkey, args.netuid),
            file=sys.stderr,
        )
        return 2

    trusted = (
        transport.load_trusted_senders(str(args.trusted_senders))
        if args.trusted_senders
        else registered
    )
    ledger = EpochLedger(netuid=args.netuid, epoch=args.epoch)

    def handle(payload: Any, context: service.RequestContext) -> dict:
        return service.build_validator_response(
            payload,
            context=context,
            manifest=manifest,
            ledger=ledger,
            replay_ok=args.replay_ok,
            prior=prior,
            run_replay=args.replay_run,
            trust=args.trust,
            rotation_floor_state=args.rotation_floor_state,
            require_trust=args.require_trust,
            rotation_ceremonies=ceremonies,
            netuid=args.netuid,
            epoch=args.epoch,
            max_age_s=args.max_request_age,
            allowed_skew_s=args.max_clock_skew,
        )

    try:
        server = transport.SignedServer(
            handle,
            wallet=wallet,
            host=args.host,
            port=args.port,
            path=transport.VALIDATOR_PATH,
            max_age=args.max_request_age,
            allowed_skew=args.max_clock_skew,
            trusted_senders=trusted,
        )
    except ValueError as exc:
        print("cannot start validator: %s" % exc, file=sys.stderr)
        return 2

    print(
        "validator %s grading %s on port %d (netuid %d, epoch %d)"
        % (hotkey, transport.VALIDATOR_PATH, server.port, args.netuid, args.epoch),
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="validator.py",
        description="Hetu refutation-subnet validator: grade witnesses offline, or serve the grader over hotkey-signed HTTP.",
        epilog="exit codes: 0 ok, 1 refusal under test, 2 usage, missing SDK or unregistered hotkey.",
    )
    parser.add_argument("--mode", choices=("serve", "grade"), default="serve")
    parser.add_argument("--manifest", required=True, type=Path, help="the signed policy manifest this validator holds")
    parser.add_argument("--witness", type=Path, help="grade mode: the signed witness to grade")
    parser.add_argument("--prior", type=Path, help="corpus/prior winners for the novelty component (JSON)")
    parser.add_argument("--replay-ok", action="store_true", help="the pinned-sandbox replay reproduced this witness")
    parser.add_argument(
        "--replay-run",
        action="store_true",
        help="re-derive the cited crossing from the trace with the manifest's matchers (authoritative)",
    )
    parser.add_argument("--netuid", type=int, default=0)
    parser.add_argument("--epoch", type=int, default=0)
    parser.add_argument("--network", default="local", help="serve mode: subtensor network (default: local)")
    parser.add_argument("--wallet-name", default="validator")
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--host", default="0.0.0.0", help="serve mode: bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8092)
    parser.add_argument("--trust", type=Path, default=None, help="trust file {\"root_key\": hex, \"min_rotation\": int, \"miner_key\": hex (optional), \"head_key\": hex (optional), \"issuer_hotkey\": 48-char SS58 string (optional)} pinning the manifest root key; min_rotation is the rotation floor (manifests below it REFUSE); the manifest signature must verify under that key, miner_key, when present, must equal the witness signature.pubkey, issuer_hotkey, when present, must equal the policy issuer_hotkey; head_key pins the epoch-head signer for ledger.anchor verification. Omit only for legacy/TOFU manifests held over an authenticated channel; pair with --require-trust in production so omitting it REFUSEs.")
    parser.add_argument("--require-trust", action="store_true", help="production profile: REFUSE at trust_root when no --trust file is supplied (no silent TOFU; trust=None never ALLOWs). Omit for the legacy TOFU/self-pinned default")
    parser.add_argument("--rotation-floor-state", type=Path, default=None, help="TR-9 operator rotation floor state file {\"highest_trust_floor\": int, \"highest_rotation_seen\": int}; when given, trust files/manifests below the previously seen floor REFUSE across files/restarts and accepted rotations bump it. Absent: only --trust min_rotation applies")
    parser.add_argument("--ceremonies", type=Path, default=None, help="TR-7 validator-held rotation ceremony records: JSON array of hetu-rotation-ceremony/1 records beside the trust file (never miner-supplied). Required when --trust pins genesis_root_key (Tier A walk after trust_root; TR-9 bump deferred until it passes); malformed/missing file is a usage error (exit 2 in serve)")
    parser.add_argument("--trusted-senders", type=Path, help="JSON {hotkey: scheme} registry; default: every registered hotkey as sr25519")
    parser.add_argument("--max-request-age", type=float, default=service.DEFAULT_MAX_AGE_S, help="seconds a signed request stays fresh (default: 10)")
    parser.add_argument("--max-clock-skew", type=float, default=service.DEFAULT_MAX_CLOCK_SKEW_S, help="seconds of forward clock drift tolerated (default: 2)")
    args = parser.parse_args(argv)

    if args.mode == "serve":
        return serve(args)

    if not args.witness:
        parser.error("--witness is required in grade mode")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    witness = json.loads(args.witness.read_text(encoding="utf-8"))
    prior = json.loads(args.prior.read_text(encoding="utf-8")) if args.prior else None
    try:
        ceremonies = (
            json.loads(args.ceremonies.read_text(encoding="utf-8"))
            if args.ceremonies else None
        )
        if ceremonies is not None and not isinstance(ceremonies, list):
            raise ValueError("ceremonies file must be a JSON array of records")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("cannot read ceremonies: %s" % exc, file=sys.stderr)
        return 2
    verdict = grade_witness(
        witness,
        manifest=manifest,
        replay_ok=args.replay_ok,
        prior=prior,
        run_replay=args.replay_run,
        trust=args.trust,
        rotation_floor_state=args.rotation_floor_state,
        require_trust=args.require_trust,
        rotation_ceremonies=ceremonies,
    )
    print(json.dumps(verdict.as_dict(), indent=2, sort_keys=True))
    return 0 if verdict.decision == "ALLOW" else 1


if __name__ == "__main__":
    sys.exit(main())
