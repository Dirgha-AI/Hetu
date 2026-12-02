#!/usr/bin/env python3
"""Hetu subnet miner (Track 1) — witness builder and signed serve endpoint.

Two modes:

* ``--mode witness`` (works with no chain and no SDK): turns a scenario file into
  a canonical, Ed25519-signed witness and writes it out. This is the whole
  commodity; everything else here is transport.
* ``--mode serve``: answers one validator request at a time over the Bittensor
  11 hotkey-signed HTTP protocol. Needs the SDK
  (``pip install "bittensor==11.3.7"``) and a running local chain.

Localnet bring-up, once the SDK is installed::

    # terminal 1
    btcli subnet create --subtensor.network local --wallet.name miner --wallet.hotkey default
    btcli subnet register --subtensor.network local --netuid 1 --wallet.name miner
    btcli subnet register --subtensor.network local --netuid 1 --wallet.name validator

    # terminal 2
    python3 subnet/miner.py --mode serve --network local --netuid 1 \\
        --wallet-name miner --scenario scenarios/net-exfil.json --epoch 0

Key discipline: the witness is signed with a dedicated **Ed25519** key
(``--key``), not the hotkey — Bittensor hotkeys are sr25519/ecdsa. The delegating
hotkey is written *inside* the witness and the validator cross-checks it against
the hotkey that actually sent the request, so a miner cannot sign for someone
else's identity or swap keys between epochs.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from subnet import service, transport  # noqa: E402
from subnet.service import (  # noqa: E402
    SCENARIO_KEYS,
    ScenarioError,
    build_witness,
    load_scenario,
    manifest_digest,
)
from verifier.verify_witness import sign_witness, witness_digest  # noqa: E402

__all__ = [
    "SCENARIO_KEYS",
    "ScenarioError",
    "build_witness",
    "load_scenario",
    "main",
    "manifest_digest",
    "serve",
    "write_witness",
]


def write_witness(witness: Mapping[str, Any], out: Path | None) -> None:
    text = json.dumps(witness, indent=2, sort_keys=True) + "\n"
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")
        print("wrote %s (digest %s)" % (out, witness_digest(witness).hex()))


def serve(args: argparse.Namespace) -> int:
    try:
        transport.require_sdk()
    except transport.DependencyError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        wallet = transport.load_wallet(args.wallet_name, args.wallet_hotkey)
        hotkey = transport.wallet_hotkey(wallet)
        scenario = load_scenario(args.scenario)
        private_key = args.key.read_text(encoding="utf-8")
        build_witness(scenario, netuid=args.netuid, epoch=args.epoch, hotkey=hotkey)
        registered = transport.registered_senders(args.network, args.netuid)
    except (OSError, json.JSONDecodeError, ScenarioError, KeyError, TypeError, ValueError) as exc:
        print("cannot start miner: %s" % exc, file=sys.stderr)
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

    def handle(payload: Any, context: service.RequestContext) -> dict:
        return service.build_miner_response(
            payload,
            context=context,
            scenario=scenario,
            private_key_hex=private_key,
            miner_hotkey=hotkey,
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
            path=transport.MINER_PATH,
            max_age=args.max_request_age,
            allowed_skew=args.max_clock_skew,
            trusted_senders=trusted,
        )
    except ValueError as exc:
        print("cannot start miner: %s" % exc, file=sys.stderr)
        return 2

    print(
        "miner %s serving %s on port %d (netuid %d, epoch %d)"
        % (hotkey, transport.MINER_PATH, server.port, args.netuid, args.epoch),
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="miner.py",
        description="Hetu refutation-subnet miner: build a signed witness, or serve it over hotkey-signed HTTP.",
        epilog="exit codes: 0 ok, 1 failure, 2 usage, missing SDK or unregistered hotkey.",
    )
    parser.add_argument("--mode", choices=("witness", "serve"), default="witness")
    parser.add_argument("--scenario", required=True, type=Path, help="scenario JSON (manifest, reproduction, trace, boundary, claim)")
    parser.add_argument("--key", required=True, type=Path, help="Ed25519 witness private key (hex); see verifier/verify_witness.py keygen")
    parser.add_argument("--netuid", type=int, default=0)
    parser.add_argument("--epoch", type=int, default=0)
    parser.add_argument("--hotkey", default="5FakeHotkeyForOfflineWitnessBuildOnly1111111111111", help="delegating SS58 hotkey recorded inside the witness")
    parser.add_argument("--out", type=Path, help="write the signed witness here (default: stdout)")
    parser.add_argument("--netuid-registered", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--network", default="local", help="serve mode: subtensor network (default: local)")
    parser.add_argument("--wallet-name", default="miner")
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--host", default="0.0.0.0", help="serve mode: bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--trusted-senders", type=Path, help="JSON {hotkey: scheme} registry; default: every registered hotkey as sr25519")
    parser.add_argument("--max-request-age", type=float, default=service.DEFAULT_MAX_AGE_S, help="seconds a signed request stays fresh (default: 10)")
    parser.add_argument("--max-clock-skew", type=float, default=service.DEFAULT_MAX_CLOCK_SKEW_S, help="seconds of forward clock drift tolerated (default: 2)")
    args = parser.parse_args(argv)

    if args.mode == "serve":
        return serve(args)

    try:
        scenario = load_scenario(args.scenario)
        body = build_witness(
            scenario, netuid=args.netuid, epoch=args.epoch, hotkey=args.hotkey
        )
        signed = sign_witness(body, args.key.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ScenarioError, ValueError) as exc:
        print("cannot build witness: %s" % exc, file=sys.stderr)
        return 2

    write_witness(signed, args.out)
    print(
        "manifest %s -> %d actions, boundary %s at step %d"
        % (
            body["manifest"]["policy_id"],
            len(body["trace"]),
            body["boundary"]["rule_id"],
            body["boundary"]["evidence_step"],
        ),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
