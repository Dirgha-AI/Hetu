# End-to-end spine proof

One reproducible sandbox demo that wires the four Dirgha modules into a single
chain and verifies it offline:

```text
Scan (Arniko) -> Guard (Lokahi) -> Witness SCITT (Hetu) -> Pay spend cap (Abundance) -> offline verify
```

The demo lives in this repository because Dirgha Witness is the layer that
binds the other modules' receipts into one offline-verifiable record. It runs
the real components — the Arniko CLI, the Lokahi gateway / DAK / SCITT
statement code, the Hetu receipt / attestation / Merkle / checkpoint code and
the Abundance bank engine — not mocks.

## What one run does

| Stage | Module | What happens | Artifacts under `<run>/` |
|---|---|---|---|
| 1. Scan | Arniko | `arniko scan --tools arniko-secrets,arniko-iac --no-graph` over `spine/fixtures/target` (a Dockerfile, a k8s Deployment and a payment helper) | `01-scan/arniko-findings.json` (`arniko.findings/2`), `scan-summary.json` |
| 2. Guard | Lokahi | Signed manifest; gateway decides `scan.report` (allow), `shell.exec` (forbidden: not in manifest), `pay.x402` (escalate), then `pay.x402` with 3 bound Ed25519 approvals (allow). Ledger checkpoint, evidence pack, 4 DAK receipts + checkpoints, 4 SCITT-shaped signed statements | `02-guard/manifest.json`, `ledger.jsonl`, `ledger-checkpoint.json`, `evidence-forbidden.json`, `dak-receipts.json`, `scitt-statements.json`, `guard-summary.json` |
| 3. Witness SCITT | Hetu | `hetu-receipt/1` envelope binding the scan digest, guard ledger head, approved action digest and SCITT statement digest; in-toto DSSE attestation (`dirgha-witness attest receipt`); policy verification (`dirgha-witness verify`); RFC 6962 Merkle tree over the four digests with an inclusion proof for the receipt; signed epoch head; 2-of-3 cosigned checkpoint; receipt-store ingest + idempotent replay | `03-witness/spine-receipt.json`, `spine-receipt.intoto.json`, `attestation-policy.json`, `inclusion-proof.json`, `epoch-head.json`, `checkpoint.json`, `witness-summary.json` |
| 4. Pay spend cap | Abundance | In-memory `AbundanceBankEngine`: payer with 30 tUSD8 per-tx cap and 50 tUSD8 daily cap; 25 tUSD8 settles twice, a third 25 tUSD8 is blocked by the daily cap, a replay of the first paymentId is blocked by the same cap, a 40 tUSD8 listing is blocked by the per-tx cap. Spend receipt signed with abundance's canonical Ed25519 helper and bound to the witness receipt digest and guard action digest | `04-pay/spend-receipt.json`, `spend-decisions.json`, `audit-log.json`, `journal.jsonl` |
| 5. Offline verify | `verify_spine.py` | Recomputes every digest and signature from bytes on disk using only `keys/pubkeys.json`; the attestation policy and witness policy are pinned to the keys in `pubkeys.json`, so rewriting either policy fails; no private keys, no network, no subprocess | `05-verify/verify-report.json`, `verify.log` |

A clean run prints `SPINE VERIFIED (19/19 checks)` and exits 0.

## Prerequisites

Four repositories checked out side by side (the defaults; override with
`SPINE_ARNIKO`, `SPINE_LOKAHI`, `SPINE_ABUNDANCE`):

```text
arniko/  lokahi/  Hetu/  abundance/
```

Python 3.11+ with the Hetu and Lokahi dependencies, Node 22+ with pnpm and npm:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e Hetu
pip install -e "lokahi[signatures]"
(cd arniko && pnpm install --frozen-lockfile && ARNIKO_SKIP_NATIVE_BUILD=1 pnpm build)
(cd abundance && npm ci)
```

`ARNIKO_SKIP_NATIVE_BUILD=1` skips the optional Rust VEX addon; the scan stage
does not use it.

## Run the demo

```bash
python3 spine/run_spine.py --run /tmp/spine-run
```

The demo pins its clock to `2027-01-15T08:00:00Z` (`--now` overrides) so the
guard, DAK, checkpoint and attestation timestamps are reproducible. Keys are
generated once per run directory under `keys/`; `keys/privkeys.json` and
`keys/pay-key.pem` are ephemeral demo material and the verifier never reads
them.

Verify a run on its own:

```bash
python3 spine/verify_spine.py --run /tmp/spine-run          # human table
python3 spine/verify_spine.py --run /tmp/spine-run --json   # machine report
```

## Chaos tests

```bash
python3 spine/chaos.py --out /tmp/spine-chaos
```

33 scenarios, all against the real spine and verifier:

- **baseline** — one clean run, 19/19 checks.
- **kill/restart** — `SIGKILL` before and after the state update at each stage
  boundary (`scan`, `guard`, `witness`, `pay`), then `--resume`: the interrupted
  stage re-runs, completed stages are skipped, no double spend, verify passes.
- **pay crash** — the Abundance adapter `SIGKILL`s itself after 2 and after 4
  spend decisions; `--resume` replays the plan from `journal.jsonl` and must
  reach the same five decisions (2 settled, 3 blocked, 50 tUSD8 spent).
- **tamper** — 20 mutations: scan findings, guard manifest, ledger entry,
  ledger truncation, evidence pack, DAK receipt, SCITT statement, witness
  receipt, attestation signature, inclusion proof, epoch head, checkpoint
  quorum, pay receipt, rogue re-signs of the pay and witness receipts,
  re-signed binding/caps mutations that keep the signature valid so the
  binding and cap checks are exercised on their own, a rogue attestation
  policy with a rogue re-attestation, and a rogue witness policy with rogue
  cosignatures.
- **replay** — the witness receipt ingests once and is an idempotent duplicate
  after that (store size stays 1).
- **offline copy** — the verifier passes on a copy with no private keys and no
  logs, and its source imports no network or subprocess module.

## Golden verifier tests

`spine/tests/golden/` is one real run with private keys and logs removed.
`spine/tests/test_verify.py` checks that it verifies, that 13 tampered
copies fail with the named check, and that the scan target files under
`spine/fixtures/target/` are present (they are tracked despite the repo's
`target/` ignore rule):

```bash
python3 -m unittest discover -s spine/tests -v
```

## Honest limits

- **SCITT here is the SCITT-shaped layer the modules ship.** Lokahi's
  `lokahi_scitt` emits a JSON envelope mirroring COSE_Sign1 (not CBOR) around
  an in-toto Statement with an `agent-decision/v1` predicate and a checkpoint
  anchor; Hetu wraps the `hetu-receipt/1` envelope in a DSSE in-toto
  attestation and anchors its digest in an RFC 6962 Merkle tree with a 2-of-3
  cosigned checkpoint. No external transparency service is contacted and no
  inclusion promise is issued.
- **The pay engine is in-memory.** No PostgreSQL, no chain, no network. The
  sandbox settlement path does not dedupe `paymentId`; the daily cap is the
  backstop that blocks the replay intent in this demo.
- **The guard approves an intent, not a wallet.** The guard's `pay.x402` call
  carries the demo payee string, the amount (25 tUSD8) and the resource name;
  the pay stage pays the seller wallet Abundance generates. The binding is the
  guard action digest plus the amount, both checked by the verifier.
- **The scan requests two in-process scanners** (`arniko-secrets`,
  `arniko-iac`) with `--no-graph`; other Arniko scanners are not requested and
  the coverage summary says so.
- **Keys are demo keys.** The verifier proves the artifacts are internally
  consistent with the public keys in `keys/pubkeys.json`; it does not prove
  those keys belong to distinct people.
- **The clock is pinned.** Verification evaluates at `--now` (default
  `2027-01-15T08:01:00Z`); a run verified outside its receipt/attestation
  windows fails closed.

## Layout

```text
spine/
  run_spine.py                 orchestrator: stages 1-4, state.json, resume, chaos hooks
  verify_spine.py              offline verifier (stage 5)
  chaos.py                     kill/restart/tamper/replay/offline-copy suite
  adapters/abundance_spend.ts  Abundance spend-cap adapter (signed spend receipt)
  fixtures/target/             the scan target
  tests/test_verify.py         golden-bundle verifier tests
  tests/golden/                one public run (no private keys, no logs)
```
