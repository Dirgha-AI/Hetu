# Hetu — build trace

The engineering record of the working session that produced this repository
(2026 Bittensor Global Hackathon, Track 1). It exists so a reviewer, a
teammate or a future maintainer can see **how** the code got here, what was
tried and rejected, which defects were found and how, and which claims in the
README are backed by a check that actually ran.

How to read it:

- **Request** quotes are verbatim from the session, typos included.
- **Evidence** lines name the check that ran and its real result. A claim with
  no named check is marked *not verified* rather than asserted.
- The session's raw logs (every tool call, prompt and output) live in the
  operator's tool, not in this repo, and are not reproduced here: they contain
  the working machine's paths and are megabytes long. This file is the curated
  record of the same session — nothing in it is reconstructed after the fact.

Environment: Linux cloud workspace, Python 3.11.2, no Docker daemon and no
Bittensor chain, so container replay and a live localnet round trip could not
be exercised here. Every check below ran offline.

## 1. Session sequence

| # | Request (verbatim) | Produced |
|---|---|---|
| 1 | "I am preparing for 2026 Bittensor Global Hackathon. Help me understand the rules, required developer resources, project ideas, and a 7-day preparation plan based on my HackQuest builder journey." | Briefing from the HackQuest listing and the Bittensor docs: track structure, prizes, judging, resources, candidate ideas, 7-day plan. |
| 2 | "push and continue" | Found there was no remote to push to; delivered the Track 1 design instead. |
| 3 | "continue" | `bittensor-hackathon/CHECKPOINT-1.md` — full Checkpoint #1 proposal: commodity, validator pipeline, anti-gaming matrix, roadmap, disclosure. |
| 4 | "Update bittensor-hackathon/CHECKPOINT-1.md with these fixes before we push: …" | Header dates corrected (today 2026-12-01, deadline 2026-12-06 15:59 UTC+8), team section filled, §6 disclosure kept auditable. |
| 5 | "how confident are you this is winning papproach" | Honest estimate: ~30% to win a Track 1 prize, ~60% top quartile, ~90% to clear Checkpoint #1, with the gap named as execution. |
| 6 | "go" | Manifest-binding defect fixed in `verifier/verify_witness.py`; `subnet/validator.py` built; 7/7 tests; proposal patched. |
| 7 | "Run QA on the current work: check it against my QA rules and checks, fix only what fails, and report each rule as passed, failed or not checked." | Three real defects found and fixed with failing-first tests; suite 7 → 16. |
| 8 | "continue" | Free-text boundary binding replaced by manifest-backed binding; `replay` upgraded from a flag to a real re-evaluation. |
| 9 | "write progress reprt and whats todo left" | `bittensor-hackathon/PROGRESS.md` — verified status, unverified surface, ordered remainder. |
| 10 | "see message an continue work -" (pasted notes) | `runner/` container-pinned replay harness; suite 25 → 41. |
| 11 | "think adversially what can 10x this what public GitHub projects already exist that exceed or do a better tjob than us …" | Prior-art comparison: every individual component is beaten publicly; the defensible asset is the composition plus on-chain settlement. |
| 12 | "now explain how do we use these repos what is the correct architecture …" | Hexagonal three-ring architecture; upstream projects become suppliers, not rivals; supply-chain stance per ring. |
| 13 | "can yo now deploy subagents and get this work done full vision and par… let's build" | Subagent build round: v11 transport, ledger, conformance/IR, policy worker. 6 of 16 agents did not finish; partial results integrated. |
| 14 | "The run used all of its steps before the plan was finished. Continue the plan from the first open item…" | Policy tests and worker finished; IR adapters and conformance vectors landed. |
| 15 | (same, next continuation) | `test_transport.py` skip removed and replaced by a failing-loudly SDK gate; 190 tests, 0 skipped. |
| 16 | "coninu working" | CI gate defect fixed (`tee` masked failures); `TestCiGate` added; 192 tests. |
| 17 | "see if you have access to https://github.com/salikshah/hetu/ -- if yes publish this repo along with this whole conversation trace" | This file, the published README, and the push. |

## 2. Decisions that shaped the code

Each of these was a fork in the road, and each is enforced by code or a test
rather than by prose alone.

1. **Be the adjudicator, not a receipt format.** Formats were being standardised
   faster than one team could publish one (`vaara.receipt/v1` is already an IETF
   draft with published vectors). So `ir/` ingests foreign receipts and the
   *output* — an integer verdict plus an anchored epoch head — is the asset.
   Enforced by: `ir/ingest.py` imports `verifier` and stdlib only; adapters never
   verify, decrypt or replay (`ir/adapters/__init__.py`).
2. **Integers only, everywhere in the scoring path.** Floats make two machines
   disagree. Components sum in ppm, weights are bps summing to exactly 10,000,
   and a witness under `MIN_SCORE_PPM` earns no slot. Enforced by: floats are a
   hard canonicalisation error (`verifier/verify_witness.py`), and
   `EpochLedger.weights` uses largest-remainder for the exact 10,000 total.
3. **Trust the bytes, never the field.** The witness's `digest` field and the
   miner-supplied manifest digest are both recomputed from the held bytes; a
   supplied digest can only ever cause a mismatch. Missing or unsigned manifest
   is REFUSE, not ESCALATE — fail closed. Enforced by: `_boundary_binding` and
   the manifest re-digest in `verifier/verify_witness.py`.
4. **Replay must actually re-evaluate.** Rules carry decidable matchers
   (`tool_absent`, `host_cidr`, `max_int`, `string_prefix`); `replay_trace`
   re-runs them over the recorded trace instead of believing a `replay_ok` flag,
   and a rule with no matcher scores nothing. Enforced by: `--replay-run`
   overrides any `--replay-ok`.
5. **The harness is the image.** Reproducibility is claimed over a digest-pinned
   container, not over "it worked on my machine". `run_replay.py --mode
   container` refuses floating tags; `--mode host-fallback` says out loud that
   the harness is unpinned.
6. **Deny by default, and out of process.** The policy bundle denies anything
   not explicitly allowed; the engine is three-valued (ALLOW/REFUSE/ESCALATE);
   the worker runs in a separate `RLIMIT`-bounded process so a malformed bundle
   cannot take the validator down.
7. **Dependencies cross rings as data or as a pinned process, never as code.**
   Ingest ring: stdlib only. Trust core: `blake3`, `cryptography`, `jsonschema`,
   hash-pinned. Transport: exactly one module imports the SDK
   (`subnet/transport.py`), so the trust core has no Bittensor dependency at all.
8. **Transport parity with bittensor 11.** `subnet/service.py` is SDK-free and
   testable; `subnet/transport.py` speaks the v11 signed-request protocol.
   Enforced by: a real serve round trip over loopback HTTP under
   `bittensor==11.3.7`, and a test that blocks the SDK in a child process and
   asserts the tier fails loudly instead of skipping.

## 3. Defects found during the build, and how

Recorded here because each is a class of bug a reviewer should check for, not a
one-off.

| Defect | How it surfaced | Fix |
|---|---|---|
| `_sender_hotkey` read `dendrite_hotkey`, a field the SDK never sets | QA pass against the real SDK attribute names | reads `synapse.dendrite.hotkey` |
| Weights summed to 9,999/10,000 bps on some distributions | QA pass on rounding | largest-remainder allocation in `EpochLedger.weights` |
| Manifest digest was hashed twice, so a tampered manifest could be laundered by the miner-supplied digest field | Self-review while writing the binding | digest recomputed over the held manifest bytes; REFUSE on mismatch |
| Boundary binding accepted free text | Continuation review | cited rule must exist in the held manifest and its wording must match the signed text byte for byte |
| `replay` was a flag, not a re-evaluation | Same review | `replay_trace` re-runs every matcher over the trace |
| CI test step piped through `tee`, so a failing suite exited 0 | Independent check of the workflow | step runs under `set -o pipefail`; proven both ways on a deliberately failing script (exit 0 without, exit 1 with) |
| `test_transport.py` skipped when the SDK was absent | Harness check on skipped tests | `@skipUnless` removed; `MissingSDKPolicyTest` runs the tier with `bittensor` blocked and asserts non-zero exit, the pinned requirement named, and no "skipped" |

## 4. Checks

Run at publish time on the code in this commit:

```
$ cd hetu-subnet && python3 -m unittest discover tests
Ran 192 tests in 4.361s
OK
```

```
$ python3 conformance/run.py --vectors conformance/vectors
12/12 vectors, exit 0
```

Also green, recorded in `PROGRESS.md`: `actionlint` v1.7.12 on
`.github/workflows/hetu-ci.yml`, `pip-audit` on the three declared trust-core
dependencies, and lock lint over both hash-pinned closures (10 + 33 pins).

## 5. Known gaps

Stated plainly, because a review that trusts this repo should know where the
verification stops.

- **No live chain.** `subtensor-localnet` mining/validating was never run here;
  the transport tier proves the SDK protocol round trip, not a metagraph
  interaction.
- **No container replay executed.** The Dockerfile and the digest-pinned
  `--mode container` path exist and are tested for their refusal behaviour, but
  there is no Docker daemon on this machine, so only `--mode host-fallback` ran
  end to end.
- **Three adapters, not six.** `lokahi`, `OAR` and `verified-runs` receipts are
  mapped in the architecture and are one `register()` call away, but they are
  not implemented. The README says so.
- **No GitHub Actions run.** CI was validated locally (workflow lint plus the
  same commands); the first real workflow run happens on this push.
