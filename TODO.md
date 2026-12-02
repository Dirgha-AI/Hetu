# Hetu — development backlog

**Updated:** 2026-12-02 · **Branch:** `main` · **Baseline:** 198 tests, 0 skipped,
`OK`; conformance 12/12.

This is the working list, in dependency order. Nothing here is claimed as done until
its check passes on this branch. Each item states the evidence that closes it, and
items marked **[you]** need something only the maintainer can supply.

Status legend: `[ ]` open · `[x]` done and verified · `[~]` blocked on an external.

---

## Phase 0 — ship what exists (now → Dec 6)

- [x] Engine, IR, policy, ledger, runner, transport, CI on this branch · done when
  `python3 -m unittest discover tests` prints `Ran 198 tests` / `OK` with no skips.
- [x] Hash-locked closures, SBOM generator, lock lint, `pipefail` on the CI test step
  · done when `tools/lock_requirements.py --check` passes and `TestCiGate` is green.
- [~] Push this tree to `github.com/salikshah/hetu` · **blocked: awaiting your approval
  of the network push.** Built and bundled, not sent: commit `189ab42` in `/tmp/publish`
  (sha256 repo matching the remote), complete-history bundle at
  `/tmp/hetu-publish.bundle`. Done when `git ls-remote origin` shows that commit.
- [~] First GitHub Actions run · **blocked on the push above.** The workflow has only
  ever run step-by-step locally; done when `hetu-ci.yml` completes green on a runner.
- [~] Submit `bittensor-hackathon/CHECKPOINT-1.md` on HackQuest before
  **2026-12-06 15:59 UTC+8** · **blocked: your registration.**
- [~] `ir.register()` for the three mapped-but-unregistered formats — Lokahi, OAR,
  ScopeBlind `verified-runs` · **blocked: no published wire spec is retrievable for them
  from here, and inventing field names would make the adapter wrong.** Done when each
  has a real sample receipt in `conformance/vectors/` (valid + malformed) and the pass
  table moves 12 → 18/18. Supply one sample per format and the adapter is one module
  plus two vectors.

## Phase 1 — make the settlement claim true (Dec 6 → Dec 18)

Everything in `ledger/` is currently exercised offline only.

- [ ] Run `subtensor-localnet` from `scripts/localnet.sh` (to be written) · done when a
  funded coldkey/hotkey exist and a block is read back through the SDK.
- [ ] Register one miner and one validator on the local chain · done when both hotkeys
  appear in the metagraph for the chosen netuid.
- [ ] Serve round trip on-chain · done when the miner answers a validator request over
  the chain transport and the validator prints `ALLOW|REFUSE|ESCALATE` with the same
  score the offline verifier produces for the same witness.
- [ ] Weight setting · done when one epoch's weights land on chain and the validator's
  local ledger matches the chain's recorded weights.
- [ ] Real anchor extrinsic · done when the 76-byte head payload is broadcast, and
  `ledger/transparency.py` re-derives the on-chain root from the published page alone.
- [ ] Chain-failure behaviour · done when a dropped connection, a reorged block and a
  rejected extrinsic each produce a named error and no partial anchor.

## Phase 2 — isolation and reproducibility

- [ ] Build `runner/Dockerfile` on a Docker host · done when the image digest is
  recorded and `--mode container --image repo@sha256:<digest>` completes a replay.
- [ ] Attach the image digest to a witness and grade it · done when a witness whose
  harness digest does not match the pinned image is REFUSEd.
- [ ] Reproduce a verdict on a second machine · done when two boxes independently
  return byte-identical verdict JSON for the same witness + manifest.
- [x] Fault injection · covered by the suite: truncated/corrupt witness bytes (CLI
  exits 2, no traceback), non-object witness (REFUSE), witness from another epoch,
  witness of another hotkey replayed as mine, copied evidence from a second hotkey
  (ESCALATE), manifest/rule mismatch, rotated-out or mismatched root key, worker crash,
  worker timeout, worker OOM under `RLIMIT_AS`, garbage/truncated/oversize worker
  frame, digest mismatch, inconsistent permit — each mapping to a non-ALLOW verdict.

## Phase 3 — stand on upstream work (ongoing, Dec 13 →)

Adapters are ingest-only on purpose; the trust core must not gain a dependency.

- [ ] `tracekit` and `vaara` adapters tracked against upstream test vectors · done
  when a new upstream vector fails our conformance run before the adapter is updated.
- [ ] Cedar as an optional evaluator behind `policy/` · done when the same bundle
  yields identical verdicts under the in-tree engine and a Cedar binary, and a
  differing verdict blocks the change.
- [ ] Trishool (SN23) score import as an ingestion adapter · done when its scores
  arrive as IR fields and never as a verdict.
- [ ] Verdict export in a second format (a `vaara`-style receipt) · done when a third
  party can verify our verdict without reading our code.

## Phase 4 — enterprise posture

- [ ] Signed releases · done when `git tag -v` verifies a tag and each tag ships an
  SBOM plus a reproducible test log.
- [ ] Reproducible builds check · done when two clean builds of the wheel produce the
  same hash.
- [ ] Dependency update policy · done when a bot PR that breaks a hash pin fails CI
  with a named reason, and `pip-audit` runs on every PR.
- [ ] Operational surface · done when a validator emits Prometheus metrics (epochs
  anchored, verdict mix, worker failures) and a runbook exists for each alert.
- [ ] Threat model document · done when every asset, trust boundary and abuse case in
  `ARCHITECTURE.md` has a matching entry with a mitigating test.

## Phase 5 — finalisation (Jan 3 → Jan 12)

- [ ] Two miners + one validator on testnet through full weight cycles, transcripts
  committed · this is the Checkpoint #2 evidence.
- [ ] Public testnet netuid recorded in the README.
- [ ] Demo video and GTM deck.
- [ ] `TRACE.md` and `PROGRESS.md` refreshed against the code as shipped.

## Deliberately not doing

- Publishing our own receipt format — the adjudicator role is the bet; formats are
  upstream's job.
- Importing upstream code into the trust core — only data crosses inward.
- LLM calls anywhere in the verdict path.

## Needs the maintainer

| Item | Why it blocks |
|---|---|
| HackQuest registration | Checkpoint #1 submission |
| Network approval for `git push` | publishes the repo |
| Funded testnet wallet | Phase 1 chain work |
| A Docker host | Phase 2 container replay |
