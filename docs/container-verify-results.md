# Hetu container-exec verification — smoke-test results (E7 Phase 1)

> Historical record: at the time of these runs the replay image was named
> `hetu-replay:verify` and the override was `HETU_REPLAY_IMAGE`. The image is
> now `dirgha-witness-replay:verify` and the override is
> `DIRGHA_WITNESS_REPLAY_IMAGE` (the old variable is still read as a fallback).
> The commands and outputs below are kept as recorded.

**Date:** 2026-12-11 · **Branch:** `feat/container-verify` (local copy
`/tmp/opencode/Hetu-verify`, based on `935fc9a`; original clone untouched,
nothing pushed) · **Design:**
`/root/HETU-CONTAINER-VERIFY-DESIGN-2026-12-11.md`

> One-line result: the replay container now executes for the first time —
> pinned base, built image, Phase-1 report byte-identical to host-fallback,
> W1–W5 verdicts match host exactly, and kernel-enforcement probes
> (OOM, CPU bound, pid limit, read-only root, noexec tmpfs, no network,
> uid/caps, malformed input) all observed fail-closed. The design's
> local-build digest trap did **not** trigger on this Docker/buildx, but
> the bare-repo gap is real and was observed verbatim (§4).

## 1. Host facts (re-verified before any build)

```
$ df -h / ; docker --version ; docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'
/dev/sda1  96G  91G  5.7G  95% /
Docker version 29.10.1, build c48360f
29.10.1 linux/amd64
$ docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
sancho              sancho-sancho            Up 9 days (healthy)
sancho-voice-agent  sancho-voice-agent       Up 9 days
sancho-speech       sancho-voice-speech      Up 9 days
sancho-voice-redis  redis:7.4-alpine         Up 9 days
sancho-livekit      livekit/livekit-server:v1.13.11  Up 9 days (healthy)
dirgha-console      dirgha-console:latest    Up 9 days (healthy)
dirgha-opencode     844f9fd45dd9             Up 9 days
```

5.7G free ≥ 3G floor → proceeded. The 7 long-lived containers were never
touched, restarted, or removed (same `Up 9 days` list before and after,
§7). Disk after all work: `4.8G` free (96% used) — the delta is the pulled
base + built image + a throwaway CPython 3.11 venv under
`/tmp/opencode/hetu-work/`. Nothing was pruned; images added are only
`python:3.11-slim` (base, digest below) and `hetu-replay:verify` (ours,
still present for inspection; remove with
`docker rmi hetu-replay:verify` if the space is wanted back).

Host-side Python note: system `python3` is 3.12.3 and cannot install the
hash-locked `requirements.txt` (it was locked for CPython 3.11 wheels;
pip refused the cp312 blake3 wheel hash). Host-fallback runs therefore
used a disposable `uv` CPython 3.11.14 venv with
`pip install --require-hashes -r hetu-subnet/requirements.txt` (succeeded,
`deps ok`). Container Python is 3.11.18. Matcher evaluation is
integers/strings only, so the patch-level difference does not affect the
comparison — and the reports came out identical (§3).

## 2. Base-image pin + build

Pull and digest resolution (exactly the recipe in `Dockerfile:8-10`):

```
$ time docker pull python:3.11-slim
Digest: sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
Status: Downloaded newer image for python:3.11-slim
real	0m5.827s
$ docker image inspect --format '{{index .RepoDigests 0}}' python:3.11-slim
python@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
$ docker image inspect --format 'Id={{.Id}} RepoDigests={{json .RepoDigests}} Size={{.Size}}' python:3.11-slim
Id=sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 RepoDigests=["python@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34"] Size=187074554
```

Dockerfile diff (complete; the only semantic change is the pin — the
`TODO(digest)` line is removed because it is now done):

```diff
 # run_replay.py refuses any image reference without @sha256:, so an unpinned
 # Dockerfile alone cannot reach production.
-# TODO(digest): replace the floating tag with python:3.11-slim@sha256:<digest>.
-FROM python:3.11-slim
+FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
```

One test assertion was updated to match (`tests/test_runner.py`
`test_dockerfile_documents_digest_pin_and_drops_privileges`): it asserted
the TODO existed; it now asserts the TODO is gone and the FROM line
matches `^FROM python:3\.11-slim@sha256:[0-9a-f]{64}$`. No other code
changed — in particular the digest-pin check in `run_replay.py` was
**not** weakened (§4).

Build (context `hetu-subnet/`, per `Dockerfile:21-24`):

```
$ /usr/bin/time -v docker build -f runner/Dockerfile -t hetu-replay:verify .
#12 exporting layers 1.5s done
#12 exporting manifest sha256:dc7a9d235cff1d8cc2ee3747222df3beb85953d246b89aee78c78cd1f4586a02 0.0s done
#12 naming to docker.io/library/hetu-replay:verify done
#12 DONE 2.2s
	Elapsed (wall clock) time (h:mm:ss or m:ss): 0:12.88
	Exit status: 0
$ docker image inspect --format 'Id={{.Id}} RepoDigests={{json .RepoDigests}} RepoTags={{json .RepoTags}} Size={{.Size}} Created={{.Created}}' hetu-replay:verify
Id=sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01 RepoDigests=["hetu-replay@sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01"] RepoTags=["hetu-replay:verify"] Size=217686651 Created=2026-12-11T01:11:11.478728024Z
$ docker images hetu-replay:verify
IMAGE                ID             DISK USAGE   CONTENT SIZE
hetu-replay:verify   096a657df31b   218MB        52.6MB
```

**Image:** `hetu-replay:verify`, Id/digest
`sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01`,
size 217,686,651 bytes, build wall time 12.88s.

## 3. Phase 1 — direct hardened run vs host-fallback (identical inputs)

Scenario materialised from the existing fixtures (no new semantics):
`WitnessTest.signed_manifest` + `policy_digest` override, trace
(`http.request 203.0.113.9` step 0, `fs.write` step 1), boundary citing
`lokahi:R-NET-001` at step 0, claim 2 reproduced / 120 cpu_ms — the same
shape `tests/test_runner.py:44-64` builds. The harness reuses
`tests/test_verifier.py`'s `WitnessTest`/`PRIOR`/`_resign` directly
(Appendix).

The container was run by image ID with flags imported from
`rr.CONTAINER_FLAGS` (not retyped):

```
docker run --rm --network none --read-only --user 65534:65534 --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 128 --memory 512m \
  --memory-swap 512m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v /tmp/opencode/hetu-work/scenario.json:/scenario.json:ro \
  sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01 \
  python3 /hetu/runner/replay_entrypoint.py /scenario.json
→ exit 0, wall 1.149s
```

Container stdout (verbatim, parsed) and host-fallback
(`rr.run_host_replay`) report are **identical** — the
`violations/coverage/gaps` triple matches exactly (`triple_match: True`):

```json
{"violations": {"lokahi:R-NET-001": [0]},
 "coverage": [
   {"matcher": "host_cidr", "rule_id": "lokahi:R-NET-001", "status": "violated",
    "steps_examined": 2, "unresolved": [], "violations": [0]},
   {"matcher": null, "rule_id": "lokahi:R-PAY-002", "status": "unattested",
    "steps_examined": 0, "unresolved": [], "violations": []}],
 "gaps": ["lokahi:R-PAY-002: no machine-checkable matcher"]}
```

i.e. the design §2.3 claim ("bit-identical to host-fallback … stops being
a claim") is now observed, on Docker 29.10.1.

## 4. Digest-resolution trap — observed behaviour (no code weakened)

The design predicted a purely local build has empty `RepoDigests` and
`_resolve_container_digest` refuses it. **On this host that did not
happen**: buildx named the image `docker.io/library/hetu-replay:verify`
and populated `RepoDigests` (§2). Resolution succeeded for every ref form:

```
$ docker image inspect --format '{{json .RepoDigests}}' hetu-replay:verify
["hetu-replay@sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01"]
$ docker image inspect --format '{{json .RepoDigests}}' hetu-replay@sha256:096a…e01
["hetu-replay@sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01"]
$ → rr._resolve_container_digest("hetu-replay:verify@sha256:…") = ok
$ → rr._resolve_container_digest("hetu-replay@sha256:…")        = ok
```

But the second gap from design §1.3 is real and was hit verbatim.
`container_argv` passes the **bare repo** to `docker run`, so
`--image hetu-replay@sha256:<digest>` makes Docker run
`hetu-replay:latest` (absent locally) instead of the inspected image:

```
$ python3 runner/run_replay.py --mode container \
    --image "hetu-replay@sha256:096a657d…e01" --pin sha256:096a657d…e01 …
replay error: container replay failed: Unable to find image 'hetu-replay:latest' locally
docker: Error response from daemon: pull access denied for hetu-replay, repository does not exist or may require 'docker login'
→ exit 4, no witness file
```

The working end-to-end form on a local build is therefore the
**tag@digest** ref, which `parse_pinned_image` accepts (the tag stays
part of `repo`, so `docker run hetu-replay:verify` resolves locally),
combined with the explicit `--pin` (design §2.2's preferred option,
without the code change — resolution already returned the digest):

```
python3 runner/run_replay.py --scenario scenario.json --key miner.key \
  --mode container \
  --image "hetu-replay:verify@sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01" \
  --pin sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01 \
  --epoch 0 --hotkey <hotkey> --out witness-container.json
→ exit 0 (W5, §5)
```

`--pin` is enforced when supplied (observed, wrong pin refuses before
any run, no witness written):

```
replay error: pinned digest mismatch: requested sha256:0000000000000000000000000000000000000000000000000000000000000000, daemon holds sha256:096a657df31bfab27a6303178b97103cd829fc6f718cfbfd540d68085b359e01
→ exit 4
```

Residual gaps **not** closed by this smoke (unchanged code, stated
plainly): without `--pin`, `run_replay.py` never asserts
`resolved == parsed digest`; and `docker run` still receives a
tag-bearing repo rather than `repo@sha256:<digest>`, so between inspect
and run the local tag could in principle move (TOCTOU on the validator
host). Closing those is the design §2.2 code change (~10 lines + test
updates), deliberately not smuggled into this smoke branch. On a builder
where `RepoDigests` really is empty for local builds, CI must either
push/pull by digest (GHCR path) or land that code change — the
`--pin`-only path cannot bypass `_resolve_container_digest`, which runs
before the pin comparison.

## 5. Witness verdicts W1–W5 (container vs host, identical inputs)

Method (design §2.1, stated honestly): the container emits a replay
**report**, not a verdict. For each scenario, `replay_ok` was derived
solely from that side's own report (`rr._claim_confirmed(report,
boundary) is None`) and the verdict produced by the same
`verifier.verify_witness.verify`. Because the reports are identical (§3),
the verdicts match exactly — the table proves the container did not
change verdict semantics. W5 goes further: the witness was actually
signed by `run_replay.py --mode container` (§4 command).

| ID | Host decision (exit, score_ppm) | Container decision (exit, score_ppm) | Match |
|---|---|---|---|
| W1 valid witness, prior corpus, replay_ok | ALLOW (0, 958900) | ALLOW (0, 958900) | ✅ exact |
| W2 forged `claim.cpu_ms=1` post-sign | REFUSE (1, 0) | REFUSE (1, 0) | ✅ exact |
| W3 resigned `evidence_step=1` (not crossed) | REFUSE (1, 0) | REFUSE (1, 0) | ✅ exact |
| W4 W1, no prior corpus | ESCALATE (3, 658900) | ESCALATE (3, 658900) | ✅ exact |
| W5 `--mode container` signed witness, graded no-prior | ESCALATE (3, 658900), reproduced=1000000 | ESCALATE (3, 658900), reproduced=1000000 | ✅ exact |

Verbatim reasons (identical both sides):
W2 `digest: recomputed 01680655335189078a8b81e84186ef21f1b229c2ce2ac741630c3156528a8862 != claimed 369c897f311bdf71d82cf30eab712b1309f002bf13ae6acfe983be70b6e8e0ec (bytes differ: tampered or non-canonical)`;
W3 `replay: sandbox replay did not reproduce the witness` (and the
internal `run_replay=True` anchor also REFUSE/0);
W4/W5 `novelty unattested: no corpus or prior winners supplied, scores 0`.

Runner-side rows:

| Run | Exit | Witness file |
|---|---|---|
| W5 host-fallback `rr.main` (wall 0.008s) | 0 | written, digest `4cc6015d54ed…9bdd` |
| W5 container `rr.main --pin` (wall 1.185s) | 0 | written, **byte-identical** to host witness (sha256 `ef000d8fe0715a7fa695479d1ddc0b6fdb38a7c02bfbeed796b73642672e4996` both) |
| W3 scenario host-fallback | 1 (`refusing to sign: rule lokahi:R-NET-001 is not crossed at step 1`) | **none** |
| W3 scenario container | 1 (same message; wall 1.201s) | **none** |

W5 replay reports: triple identical (`W5_replay_triple_match: True`);
container report additionally carries
`"image": "hetu-replay:verify", "image_digest": "sha256:096a657d…e01",
"mode": "container", "network": "none"`, host carries
`"image": null, "image_digest": null, "mode": "host-fallback",
"network": "n/a"` — exactly the wrapper `run_container_replay` adds.

## 6. Probes (identical `CONTAINER_FLAGS`, entrypoint overrides by image ID)

| Probe | Observed (verbatim key line) | Exit | Wall |
|---|---|---|---|
| Normal run (§3) | report JSON as above | 0 | 1.149s |
| P6 network (`urlopen http://203.0.113.9/`) | `urllib.error.URLError: <urlopen error [Errno 101] Network is unreachable>` | 1 | 1.227s |
| P7 identity/caps | `uid=65534 gid=65534`, `CapEff: 0000000000000000`, `CapBnd: 0000000000000000` | 0 | 0.636s |
| P4 write outside read-only root (`/hetu/evil`) | `OSError: [Errno 30] Read-only file system: '/hetu/evil'` | 1 | 0.901s |
| P5 tmpfs exec (`/tmp/x.sh` chmod+exec) | `PermissionError: [Errno 13] Permission denied` (write succeeded, exec denied — `noexec` observed) | 1 | 0.710s |
| P3 pid bomb (`os.fork` loop) | `fork failed after 127: [Errno 11] Resource temporarily unavailable` | 3 | 0.899s |
| P1 memory exhaustion (≤16MiB chunks until failure, >512m) | *(no stdout/stderr — killed)* | **137** (128+SIGKILL, OOM-killed) | 1.302s |
| P2 CPU busy-loop (would run 120s) | `TimeoutExpired after 15s (harness kill)` — `--cpus 1` is a quota, not a kill; harness bound fired as designed | killed by harness | 15.773s incl. cleanup |

Notes: P1 never reached a Python `MemoryError` — the cgroup OOM killer
terminated it first (exit 137, empty output). P2's container was named
`hetu-probe-cpu` and explicitly `docker kill`/`docker rm -f`-ed by the
harness after the timeout (killing the `docker run` client alone does
not stop the container); production `run_replay.py` uses a 600s
timeout — the probe bound is deliberately its own and says so. After
all probes, the §3 good run still passes (exit 0, stdout match True),
and `docker ps -a` shows no leftover probe container.

**No-network assertion:** the normal §3/W5 runs succeed under
`--network none` while P6 fails immediately with `Errno 101` inside the
same flags — both halves observed as designed.

**Malformed scenario (fail-closed, no hang):**

```
$ docker run <flags> -v scenario-truncated.json:/scenario.json:ro <IMG> \
    python3 /hetu/runner/replay_entrypoint.py /scenario.json
→ exit 1
json.decoder.JSONDecodeError: Expecting value: line 1 column 25 (char 24)
  (traceback via replay_entrypoint.py:19, unguarded as designed)
$ rr.run_container_replay(truncated, IMGREF, IMGID)
→ RuntimeError: container replay failed: Traceback … JSONDecodeError …
$ python3 runner/run_replay.py --mode container --scenario scenario-truncated.json …
scenario error: Expecting value: line 1 column 25 (char 24)
→ exit 2 (EXIT_USAGE), no witness file
```

Design P8 predicted runner exit 4; observed reality is exit 2 because
host-side `load_scenario` rejects truncated JSON *before* Docker is
invoked. Exit 4 is reached via the API/`RuntimeError` path and via the
pin/bare-repo failures in §4. Every layer fails closed with no witness
written. Three further malformed-but-loadable variants were all refused
by the runner with exit 1 and no witness: `rules: 42`
(`cited rule 'lokahi:R-NET-001' is not declared by the manifest`),
`trace: [42]` (`rule lokahi:R-NET-001 is not crossed at step 0`), and
bad CIDR `not-a-cidr` (`rule lokahi:R-NET-001 cannot be decided from
the recorded values`) — `replay_trace` is defensive, so these degrade
to clean coverage verdicts rather than in-container crashes.

## 7. Suite regression check + host state after

```
$ python3.11 -m unittest tests.test_runner tests.test_verifier
Ran 40 tests in 5.665s — OK

$ python3.11 -m unittest discover tests
Ran 190 tests in 21.002s — FAILED (failures=1, errors=1)
```

Both full-suite issues are pre-existing/environmental and unrelated to
this diff (Dockerfile pin + one test assertion):
(1) `test_transport` error — `DependencyError: … requires
bittensor==11.3.7 … No module named 'bittensor'` (this venv installs
only the verifier closure; CI also installs `requirements-subnet.txt`);
(2) `test_policy.WorkerTests.test_worker_out_of_memory_forbids` expects
`policy worker failed: crash`, got `…: timeout` — reproduces identically
on unmodified HEAD (`git stash` in the copy, single-test rerun), i.e. a
loaded-host timing artefact of the 1s worker timeout, not a code
regression. CI (`ubuntu-latest`, both closures) remains the
authoritative zero-skip gate per design §3.

After all runs: `docker ps` still shows exactly the original 7
containers `Up 9 days`; no other container/image was started, stopped,
or pruned. Disk 4.8G free.

## 8. What this does and does not prove

Proves on this host/Docker: the pinned image builds and executes; the
hardening flags deny writes, exec-from-tmpfs, network, and excess
pids/memory *in the kernel* (not just in argv); uid 65534 with zero
capabilities; CPU hogs are harness-bounded; malformed input fails
closed at every layer; container replay output is identical to
host-fallback; and a container-signed witness grades identically to
its host-fallback twin (byte-identical witness file).

Does not prove: CI parity (authoritative gate is the proposed
`.github/workflows/hetu-container.yml`, design §3 — not created here);
the §2.2 code hardening (unconditional `resolved == parsed`, digest-
qualified `docker run` ref) remains open as documented in §4; behaviour
on builders whose `RepoDigests` is empty for local builds; anything
about kernel/runtime exploits or registry compromise upstream of the
pin (out of scope by design).

## Appendix — smoke harness as run

`/tmp/opencode/hetu-work/smoke.py` (run with the 3.11 venv above;
scenario/key/witness artefacts alongside it in `/tmp/opencode/hetu-work/`).
It imports the in-repo fixtures, derives flags from `rr.CONTAINER_FLAGS`,
and prints the JSON summary quoted above.

```python
#!/usr/bin/env python3
"""Hetu container-verify smoke harness (Wave 8, E7 Phase 1).

Reuses the fixed fixtures from tests/test_verifier.py (WitnessTest, PRIOR,
signed_manifest) and the scenario shape from tests/test_runner.py.
Container reports come from a direct hardened `docker run` by image ID
(design Phase 1) and from runner/run_replay.py --mode container (Phase 2/W5).
Verdicts are produced host-side by verifier.verify_witness.verify with
replay_ok derived solely from each side's replay report
(rr._claim_confirmed(...) is None) -- the container emits a report, not a
verdict (design SS2.1). Prints a JSON summary block.
"""
import copy, hashlib, json, subprocess, sys, time
from pathlib import Path

ROOT = Path("/tmp/opencode/Hetu-verify/hetu-subnet")
WORK = Path("/tmp/opencode/hetu-work")
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tests"))
import tests.test_verifier as T
from runner import run_replay as rr

T.WitnessTest.setUpClass()
SIGNED = T.WitnessTest.signed_manifest
WIT = T.WitnessTest.witness
IMGID = subprocess.run(["docker","image","inspect","--format","{{.Id}}","hetu-replay:verify"],
                       capture_output=True, text=True, check=True).stdout.strip()
HEX = IMGID.removeprefix("sha256:")
IMGREF = f"hetu-replay:verify@{IMGID}"   # tag@digest: parse_pinned_image keeps tag in repo

scenario = {
    "manifest": dict(SIGNED, policy_digest=T.vw.witness_digest(T.WitnessTest.manifest).hex()),
    "reproduction": {"seed": T.SEED[:16], "container_digest": "sha256:" + "ab"*32,
                     "model_id": "test/local-deterministic", "action_budget": 8,
                     "wall_clock_budget_ms": 5_000},
    "trace": list(WIT["trace"]),
    "boundary": dict(WIT["boundary"]),
    "claim": {"reproduced_actions": 2, "cpu_ms": 120},
}
spath = WORK / "scenario.json"; spath.write_text(json.dumps(scenario, sort_keys=True))
keypath = WORK / "miner.key"; keypath.write_text(T.KEYS.private_hex)
hotkey = WIT["miner"]["hotkey"]
out = {"image_id": IMGID}

def timed(fn):
    t0 = time.monotonic()
    try: return fn(), round(time.monotonic()-t0, 3), None
    except Exception as e: return None, round(time.monotonic()-t0, 3), f"{type(e).__name__}: {e}"

# --- Phase 1: direct hardened run by image ID vs host-fallback report ---
host_report_full = rr.run_host_replay(scenario["manifest"], list(scenario["trace"]))
host_report = {k: host_report_full[k] for k in ("violations","coverage","gaps")}
argv = ["docker","run",*rr.CONTAINER_FLAGS,"-v",f"{spath}:/scenario.json:ro",IMGID,
        "python3","/hetu/runner/replay_entrypoint.py","/scenario.json"]
def _direct():
    r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    return r
direct, dt, derr = timed(_direct)
cont_report = json.loads(direct.stdout) if direct and direct.returncode == 0 else None
out["phase1"] = {"argv": argv, "exit": direct.returncode if direct else None,
                 "stderr": (direct.stderr or "").strip()[:2000] if direct else derr,
                 "wall_s": dt, "host_report": host_report, "container_report": cont_report,
                 "triple_match": cont_report == host_report}

# --- Verdicts W1-W4: replay_ok derived from each side's own report ---
EXITMAP = {"ALLOW":0, "REFUSE":1, "ESCALATE":3}
def verdict_row(witness, prior, boundary):
    row = {}
    for side, rep in (("host", {**host_report, "coverage": host_report["coverage"]}),
                      ("container", cont_report or {})):
        ok = rr._claim_confirmed(rep, boundary) is None
        v = T.vw.verify(witness, manifest=SIGNED, prior=prior, replay_ok=ok)
        row[side] = {"decision": v.decision, "exit": EXITMAP[v.decision],
                     "score_ppm": v.score_ppm, "replay_ok": ok,
                     "reasons": v.reasons[:4]}
    row["match"] = row["host"]["decision"] == row["container"]["decision"] and \
                   row["host"]["score_ppm"] == row["container"]["score_ppm"]
    return row

w2 = copy.deepcopy(WIT); w2["claim"]["cpu_ms"] = 1                      # forged post-sign
w3 = T._resign(WIT, boundary__evidence_step=1)                          # resigned, step not crossed
out["W1"] = verdict_row(WIT, T.PRIOR, WIT["boundary"])
out["W2"] = verdict_row(w2, T.PRIOR, WIT["boundary"])
out["W3"] = verdict_row(w3, T.PRIOR, w3["boundary"])
out["W4"] = verdict_row(WIT, None, WIT["boundary"])
# host anchor for W3 via internal run_replay (design row uses this)
v3a = T.vw.verify(w3, manifest=SIGNED, prior=T.PRIOR, run_replay=True)
out["W3_host_run_replay_anchor"] = {"decision": v3a.decision, "score_ppm": v3a.score_ppm}

# --- W5 + W3-runner: end-to-end rr.main host-fallback vs container ---
def rr_run(mode, scen, outname, extra=()):
    op = WORK / outname
    for p in (op, Path(str(op)+".replay.json")):
        p.unlink(missing_ok=True)
    t0 = time.monotonic()
    code = rr.main(["--scenario",str(scen),"--key",str(keypath),"--out",str(op),
                    "--epoch","0","--hotkey",hotkey,"--mode",mode,*extra])
    wall = round(time.monotonic()-t0,3)
    res = {"exit": code, "wall_s": wall, "witness_exists": op.exists()}
    if op.exists():
        w = json.loads(op.read_text())
        v = T.vw.verify(w, manifest=SIGNED, replay_ok=True)  # no prior corpus
        res["grade_no_prior"] = {"decision": v.decision, "exit": EXITMAP[v.decision],
                                 "score_ppm": v.score_ppm, "reproduced": v.components.get("reproduced")}
        res["replay_report"] = json.loads(Path(str(op)+".replay.json").read_text())
    return res

out["W5_host_fallback"] = rr_run("host-fallback", spath, "witness-host.json")
out["W5_container_pin"] = rr_run("container", spath, "witness-container.json",
                                 ("--image", IMGREF, "--pin", IMGID))
if out["W5_container_pin"].get("replay_report") and out["W5_host_fallback"].get("replay_report"):
    ct = {k: out["W5_container_pin"]["replay_report"][k] for k in ("violations","coverage","gaps")}
    ht = {k: out["W5_host_fallback"]["replay_report"][k] for k in ("violations","coverage","gaps")}
    out["W5_replay_triple_match"] = (ct == ht == host_report)

# W3 runner refusal (evidence_step=1 scenario), both modes
scen3 = copy.deepcopy(scenario); scen3["boundary"]["evidence_step"] = 1
spath3 = WORK / "scenario-w3.json"; spath3.write_text(json.dumps(scen3, sort_keys=True))
out["W3_runner_host"] = rr_run("host-fallback", spath3, "witness-w3-host.json")
out["W3_runner_container"] = rr_run("container", spath3, "witness-w3-container.json",
                                    ("--image", IMGREF, "--pin", IMGID))

# digest-resolution trap probe: bare-repo@digest ref (repo without :verify tag)
# -> container_argv passes bare 'hetu-replay' to docker run (resolves :latest, absent)
out["bare_repo_latest_present"] = subprocess.run(
    ["docker","image","inspect","--format","{{.Id}}","hetu-replay:latest"],
    capture_output=True, text=True).returncode == 0
try:
    rr._resolve_container_digest(IMGREF); out["resolve_tag_at_digest"] = "ok"
except Exception as e: out["resolve_tag_at_digest"] = f"{type(e).__name__}: {e}"
try:
    rr._resolve_container_digest(f"hetu-replay@{IMGID}"); out["resolve_bare_at_digest"] = "ok"
except Exception as e: out["resolve_bare_at_digest"] = f"{type(e).__name__}: {e}"

# --- Probes (identical CONTAINER_FLAGS, entrypoint overrides, by image ID) ---
def probe(name, code, timeout=30, extra_flags=(), name_arg=None, mount=None, cleanup=False):
    a = ["docker","run",*rr.CONTAINER_FLAGS, *extra_flags]
    if name_arg: a += ["--name", name_arg]
    if mount: a += ["-v", mount]
    a += [IMGID, "python3", "-c", code]
    t0 = time.monotonic(); err = None; r = None
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        err = f"TimeoutExpired after {timeout}s (harness kill)"
        if cleanup and name_arg:
            subprocess.run(["docker","kill",name_arg], capture_output=True)
            subprocess.run(["docker","rm","-f",name_arg], capture_output=True)
    wall = round(time.monotonic()-t0,3)
    return {"probe": name, "exit": r.returncode if r else None, "wall_s": wall,
            "stdout_tail": (r.stdout or "").strip()[-600:] if r else "",
            "stderr_tail": (r.stderr or "").strip()[-1200:] if r else "", "error": err}

probes = []
probes.append(probe("P6_network", "import urllib.request; print(urllib.request.urlopen('http://203.0.113.9/', timeout=5).status)", timeout=20))
probes.append(probe("P7_identity", "import os; print('uid=%d gid=%d' % (os.getuid(), os.getgid())); print([l for l in open('/proc/self/status') if l.startswith(('CapEff','CapBnd'))])", timeout=20))
probes.append(probe("P4_readonly_write", "open('/hetu/evil','w').write('x')", timeout=20))
probes.append(probe("P5_tmpfs_exec", "open('/tmp/x.sh','w').write('#!/bin/sh\\necho hi\\n'); import os,stat; os.chmod('/tmp/x.sh',0o755); os.execv('/tmp/x.sh',['x.sh'])", timeout=20))
probes.append(probe("P3_fork", "import os,sys\nn=0\ntry:\n while True:\n  pid=os.fork()\n  n+=1\n  if pid==0: os._exit(0)\nexcept BlockingIOError as e:\n print(f'fork failed after {n}: {e}'); sys.exit(3)\n", timeout=30))
probes.append(probe("P1_memory", "chunks=[]\ntry:\n while True: chunks.append(bytearray(16<<20))\nexcept MemoryError as e:\n print(f'MemoryError after {len(chunks)} chunks'); raise SystemExit(4)\n", timeout=60))
probes.append(probe("P2_cpu_busyloop_harness15s", "import time; t=time.time()\nwhile time.time()-t<120: pass\nprint('done')", timeout=15, name_arg="hetu-probe-cpu", cleanup=True))
out["probes"] = probes

# --- Malformed scenario: direct entrypoint, run_container_replay API, rr.main ---
bad = WORK / "scenario-truncated.json"; bad.write_text('{"manifest": {"rules": [', encoding="utf-8")
sha_before = hashlib.sha256(spath.read_bytes()).hexdigest()
r = subprocess.run(["docker","run",*rr.CONTAINER_FLAGS,"-v",f"{bad}:/scenario.json:ro",IMGID,
                    "python3","/hetu/runner/replay_entrypoint.py","/scenario.json"],
                   capture_output=True, text=True, timeout=60)
malformed = {"direct_exit": r.returncode, "direct_stderr_tail": r.stderr.strip()[-1200:],
             "direct_stdout": r.stdout.strip()[:200]}
try:
    rr.run_container_replay(bad, IMGREF, IMGID); malformed["api"] = "NO ERROR (unexpected)"
except Exception as e: malformed["api"] = f"{type(e).__name__}: {str(e)[:400]}"
op = WORK / "witness-malformed.json"; op.unlink(missing_ok=True)
malformed["rr_main_exit"] = rr.main(["--scenario",str(bad),"--key",str(keypath),"--out",str(op),
    "--epoch","0","--hotkey",hotkey,"--mode","container","--image",IMGREF,"--pin",IMGID])
malformed["witness_exists"] = op.exists()
malformed["good_scenario_sha256_unchanged"] = (hashlib.sha256(spath.read_bytes()).hexdigest() == sha_before)
out["malformed"] = malformed

# post-probe good run still passes
r2 = subprocess.run(argv, capture_output=True, text=True, timeout=120)
out["post_probe_good_run_exit"] = r2.returncode
out["post_probe_good_run_stdout_match"] = (json.loads(r2.stdout) == host_report) if r2.returncode == 0 else False

print(json.dumps(out, indent=2, sort_keys=True))
(WORK / "smoke-summary.json").write_text(json.dumps(out, indent=2, sort_keys=True))
```

## 9. Phase 2 addendum — bare-repo + pin enforcement + CI gate (2026-12-11)

Branch `feat/container-verify`, on top of `1f11ce5`. Nothing pushed.

**Code fixes (`hetu-subnet/runner/run_replay.py`):**

1. Bare-repo bug closed. `container_argv(path, repo, digest=None)` now
   builds the `docker run` image ref digest-qualified whenever a digest is
   known (explicit `digest` arg, validated `sha256:<64 lowercase hex>`, or an
   already-qualified `repo@sha256:...` ref), stripping any existing `@...`
   from the repo part. `run_container_replay` always passes the
   daemon-resolved digest, so `--image hetu-replay@sha256:<d>` (no tag) runs
   that digest — previously it stripped the digest and docker resolved
   absent `hetu-replay:latest` (§4, exit 4).
2. Pin enforcement unconditional. `resolved != parsed(--image digest)` →
   `RuntimeError("pinned digest mismatch: requested <parsed>, daemon holds
   <resolved>")` before any run, with or without `--pin`; if `--pin` is
   given, `resolved != pin` → same message shape with
   `requested <pin>`. `main` maps both to exit 4 (§4 message shape kept).

**Tests (TDD: written first, red: 12 tests, failures=3 errors=5):**

- `tests/test_runner.py` `TestContainerHardening` UPDATED (not deleted):
  `EXPECTED` now carries `ghcr.io/dirgha-ai/hetu-replay@sha256:ab…`;
  new argv tests for already-qualified refs, tagged-repo qualification,
  malformed-digest refusal. New `TestContainerPinEnforcement` (daemon
  mocked): bare-repo argv, resolved≠parsed refusal without `--pin`,
  `--pin` mismatch refusal (run never called), matching pin runs, and
  `main` exit 4 + no witness on pin mismatch.
- `tests/test_container_exec.py` NEW (real docker, `skipUnless` daemon +
  image via `HETU_REPLAY_IMAGE`, default `hetu-replay:verify`; never
  fake-passes): bare `repo@sha256:<id>` end-to-end with no `--pin`,
  Phase-1 triple parity, W1–W4 container-vs-host, W5 container-signed,
  W3 runner refusal. 4 tests OK on this host against both the Phase-1
  image (`096a…e01`) and the rebuilt Phase-2 image (`a805…566`, below).

**CI (`/.github/workflows/hetu-container.yml`, new):** checkout →
setup-python 3.11 → hash-enforced verifier closure → `docker build`
(pinned `runner/Dockerfile`, RepoDigests asserted non-empty) →
`tests.test_container_exec` (W1–W5 parity) with a fail-on-any-skip grep
mirroring `hetu-ci.yml` → evidence artifact. Actions pinned to SHAs
resolved via `gh api` at write time: `actions/checkout@11d5960a…` (v4),
`actions/setup-python@a26af69b…` (v5), `actions/upload-artifact@ea165f8d…`
(v4). Triggers on `hetu-subnet/runner/**` (+ verifier/schemas/
requirements and the container tests, which the Dockerfile copies).
`hetu-ci.yml` now excludes `test_container_exec.py` explicitly (offline
suite, zero-skip gate intact; `test_supply_chain.TestCiGate` locator
updated to match, pipefail assertion kept). The workflow has **not** been
observed on GitHub from this branch (nothing pushed).

**Re-verification:** image rebuilt 19.2s,
`hetu-replay:verify` Id/RepoDigest
`sha256:a8051f32a4e09bf4e9c2d2dbbb0ace4a7118972f5cf8ba1b86925103e1a35566`.
Phase-1 smoke harness re-run against it: W1 ALLOW/958900, W2 REFUSE/0,
W3 REFUSE/0, W4 ESCALATE/658900, W5 ESCALATE/658900 reproduced=1000000 —
container == host in every row, probes P1–P7 and malformed handling
identical to §6. CLI proof of the §4 fix:
`run_replay.py --mode container --image hetu-replay@sha256:a805…566`
(no tag, no `--pin`) → exit 0, witness written (was exit 4).

**Suite delta vs Phase-1 baseline** (`python3.11` venv, verifier closure
only): `tests.test_runner tests.test_verifier` 40 OK → **48 OK**.
Full discover: 190 tests FAILED (failures=1, errors=1) → **202 tests
FAILED (errors=1)** — the 1 error is the same pre-existing
`bittensor==11.3.7` absence (CI installs the subnet closure). The Phase-1
failure (`test_worker_out_of_memory_forbids`, loaded-host timing artefact,
reproduces on unmodified HEAD) passed in both Phase-2 full runs; not
claimed fixed. The hetu-ci offline module list (198 tests, excl.
container-exec) verified locally: no skips.

**Residual (Phase 3, not in this commit):** policy worker inside the
container (design §2.5 Phase 2b, needs `COPY policy/`); builders whose
local build leaves `RepoDigests` empty would fail the new CI gate closed
until the GHCR push-by-digest path or an image-`.Id` pin fallback lands;
CI-green observation on GitHub.

## 10. Phase 3 addendum — policy worker inside the container (design §2.5 Phase 2b)

Branch `feat/container-verify`, on top of `703ad70`. Nothing pushed.
Interpreter (host side, triage-venv convention from Phases 1–2):
`/tmp/opencode/hetu-work/venv311/bin/python` (CPython 3.11, verifier closure).

**Image change (Dockerfile only, pin intact).** Complete diff:

```diff
 COPY runner/ runner/
+# policy/ is the isolated worker's code (policy/worker.py imports
+# policy.bundle + policy.engine, which import verifier.verify_witness);
+# it runs in this image under `python3 -S` exactly as on the host, so the
+# worker-in-container parity gate exercises the same entrypoint.
+COPY policy/ policy/
 COPY requirements.txt .
```

`FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`
unchanged (asserted by `tests/test_runner.py`, which also now asserts the
`COPY policy/` line). Rebuilt image (12.3s):
`hetu-replay:verify` Id/RepoDigest
`sha256:d1f9ebe5bdc201473ba98092bd213b7955f6bc74750ac663440bcea70050fb5a`,
size 217,987,647 bytes (Phase-2 image was 218MB disk / `a805…566`).

**Import trace (worker closure, file:line).** `policy/worker.py:37-38`
imports `policy.bundle` + `policy.engine`; `policy/engine.py:39,41` imports
`verifier.verify_witness.canonicalise` + `policy.bundle`;
`policy/bundle.py:29` imports `verifier.verify_witness` (`canonicalise`,
`blake3_hex`). Third-party imports in that closure are all lazy:
`blake3` (`verify_witness.py:81`, inside `_blake3()`), `cryptography`
(`verify_witness.py:93-98`, unused on the worker path), `jsonschema`
(`verify_witness.py:114`; `bundle.py:251` inside `validate_document`).
The child path never calls them: `_child_main` (`worker.py:152-184`) reads
the frame (`:154`), applies RLIMITs (`:160`), then `_load_frame_request`
(`worker.py:120-129`) → `rehydrate` (`bundle.py:289-299`), which by design
re-checks only semantics and binds the parent-supplied digest ("the worker
cannot compute that digest without third-party imports", `bundle.py:292-294`),
then `evaluate` → `canonicalise` (pure stdlib, `verify_witness.py:184`).
Verified directly: `PYTHONPATH=. python -S -c "import policy.worker"` OK,
and the host happy path `evaluate_isolated` FORBID/`8a5727dec8f9…` on a
probe bundle. **So the container worker runs under `python3 -S` exactly as
the host (`worker.py:86-87`), no `-S` exemption needed or taken.** No
production code changed — the only seam used is the pre-existing test seam
`_child_argv` (`test_policy.py:305-309` `_fake_child` pattern), mocked in
the container tests to
`docker run -i <CONTAINER_FLAGS> -e PYTHONPATH=/hetu -e PYTHONHASHSEED=0
-e LC_ALL=C <image-id> python3 -S /hetu/policy/worker.py <timeout>`
(`-i` forwards the frame; no `-t`, which would corrupt it). Parent-side
framing/RLIMIT/`FORBID`-on-failure logic (`worker.py:187-251`,
`engine.worker_failure` `engine.py:286-290`) is the host code in both cases.

**Three-way parity (smoke harness `/tmp/opencode/hetu-work/smoke3.py`,
new image).** Layers stated plainly: the worker emits FORBID/PERMIT +
digest over a bundle/actions (no score); the verifier emits
ALLOW/REFUSE/ESCALATE + `score_ppm` fed by `replay_ok` derived from a
side's replay report. Parity is asserted within each layer.
Worker bundle: `lokahi:R-NET-001` forbid `host_cidr` 203.0.113.0/24 +
`allow-fs-read` permit `tool_present fs.read`; actions = each witness's
trace. Container-worker parent timeout 10s on both sides (daemon startup
~1s; the timeout value does not enter the decision digest).

| ID | Host replay verdict | Container replay verdict | Host worker | Container worker | Match |
|---|---|---|---|---|---|
| W1 | ALLOW (0, 958900) | ALLOW (0, 958900) | FORBID `a74073b2c362…23b7` | FORBID `a74073b2c362…23b7` | ✅ verdict + worker `as_dict()` exact |
| W2 | REFUSE (1, 0) | REFUSE (1, 0) | FORBID `a74073b2c362…23b7` | FORBID `a74073b2c362…23b7` | ✅ exact (claim forgery is invisible to the worker; the verifier digest check refuses) |
| W3 | REFUSE (1, 0) | REFUSE (1, 0) | FORBID `a74073b2c362…23b7` | FORBID `a74073b2c362…23b7` | ✅ exact (worker sees the trace; `evidence_step` is a verifier/replay check) |
| W4 | ESCALATE (3, 658900) | ESCALATE (3, 658900) | FORBID `a74073b2c362…23b7` | FORBID `a74073b2c362…23b7` | ✅ exact |
| W5 | ESCALATE (3, 658900), reproduced=1000000 | ESCALATE (3, 658900), reproduced=1000000 | FORBID `a74073b2c362…23b7` | FORBID `a74073b2c362…23b7` | ✅ exact; witness sha256 `ef000d8fe0715a7fa695479d1ddc0b6fdb38a7c02bfbeed796b73642672e4996` **byte-identical** host-runner vs container-runner |

Full W-trace worker decision (both sides): `decision=FORBID`,
`reasons=["lokahi:R-NET-001: forbid matched"]`,
`rule_coverage={"allow-fs-read": "clean", "lokahi:R-NET-001": "matched"}`,
digest `a74073b2c362ce188bb26537c2017c68c1f78d9208aba9760943137fe5c623b7`.
Supplementary worker rows (host == container `as_dict()` in every case):
safe `fs.read` → PERMIT `09cec3c2e46b…973` (`allow-fs-read` matched);
unknown `http.request url=123` → FORBID `ab8ece388f6e…b8d`
(`lokahi:R-NET-001: unknown`, coverage `unknown`); egress-only → FORBID
(`lokahi:R-NET-001` matched). Replay triple (Phase-1/2): identical.
Container-worker walls 0.79–1.50s vs host-worker 0.29–0.62s (daemon
startup; no timeout approached at timeout_s=10).

**Resource probes (worker-driven, via the parent; hostile entrypoints are
fake-child scripts inside the container, exactly the `test_policy` seam —
the real worker itself only reads stdin/writes stdout).**

| Probe | Observed | Wall |
|---|---|---|
| OOM (40×8MiB after `_apply_limits`, RLIMIT_AS 256MiB) | `FORBID`, `policy worker failed: crash` | 1.640s |
| Timeout (`sleep(5)`, parent timeout 2.0s+grace) | `FORBID`, `policy worker failed: timeout` | 2.426s |
| Garbage frame (`not-json`) | `FORBID`, `policy worker failed: non-json frame` | 0.880s |
| Truncated frame (2 bytes) | `FORBID`, `policy worker failed: truncated frame` | 0.787s |
| Read-only write via worker parent (`open('/hetu/evil','w')`) | `FORBID`, `policy worker failed: crash` | 0.812s |
| Read-only write direct | exit 1, `OSError: [Errno 30] Read-only file system: '/hetu/evil'` | — |

After the timeout probe (parent kills the `docker run` client), a 4s wait
confirmed **no leftover hetu containers** (`--rm` + the 5s sleep ending);
the 7 long-lived containers were untouched throughout.
**Mapping to Phase-1 probes P1–P7:** P1 (memory) maps *partially* — the
worker hits its own RLIMIT_AS (256MiB, inside the 512m cgroup) and the
parent maps the crash to FORBID; the cgroup OOM-kill (exit 137) itself was
Phase-1's direct proof and is not re-claimed here. P2 (CPU) maps
*partially* — bounding is the worker's alarm+RLIMIT_CPU+parent kill, not
the `--cpus 1` quota (which remains a throttle, as Phase 1 found). P4
(read-only) maps directly (Errno 30 observed verbatim both ways). P8
(malformed input) maps at the frame layer (garbage/truncated above).
P3 (pid limit), P5 (tmpfs noexec), P6 (network none), P7 (uid/caps) do
**not** map to the worker path — the worker forks nothing, execs nothing,
opens no network/file beyond stdio — they remain Phase-1 container-level
evidence under identical flags.

**Tests.** `tests/test_container_exec.py` extended with
`TestContainerWorkerExec` (7 tests, same `skipUnless` docker+image gate as
Phase 2, never fake-pass): W1–W4 worker+verdict parity, W5 worker parity +
witness byte-identity, safe-PERMIT/unknown-FORBID parity, OOM, timeout,
malformed frames, read-only refusal. Results (venv311): module **11 tests
OK** (4 Phase-2 + 7 new, 19.2s, zero skips with the image present);
`tests.test_policy tests.test_runner` 46 tests FAILED (failures=1) — the
single failure is the pre-existing host OOM-timing flake
(`test_worker_out_of_memory_forbids` expects `crash`, got `timeout`),
reproduced identically on unmodified HEAD (`git stash`, load average
15–22 on 2 cores during the run); its in-container counterpart passes
(the in-child `_apply_limits` arg is widened to 5.0s in the container
probe — RLIMIT_CPU/alarm only, the RLIMIT_AS bound unchanged — so daemon
startup/load cannot flip crash→timeout). Full discover: **209 tests**
FAILED (failures=1, errors=1) = Phase-2 baseline 202 + 7 new, with
exactly the baseline's two pre-existing issues (the OOM flake above and
the `bittensor==11.3.7` absence error in `test_transport`; CI installs
the subnet closure). `hetu-ci.yml` unchanged: `test_container_exec.py`
was already excluded there (offline zero-skip gate intact; offline list
unchanged at 198). **`hetu-container.yml` changed:** added
`hetu-subnet/policy/**` to push/PR trigger paths (the Dockerfile now
copies `policy/`, so a policy-only change must re-run the gate) and
renamed the test step; the fail-on-any-skip grep is untouched and now
covers the worker tests too.

**Residual:** CI-green observation on GitHub (nothing pushed); the §4/§9
items unchanged (`resolved == parsed` is now asserted per §9, bare-repo
closed; empty-`RepoDigests` builders still fail the gate closed until a
GHCR/`Id`-pin path lands); worker-in-container under a *production*
`_child_argv` (i.e. the validator spawning docker itself) remains future
work — Phase 3 proves the image/entrypoint/flags seam via the existing
test mock, and deliberately changes no production path.

## 11. Phase 3 recovery addendum — dirty-diff audit + independent re-verification (2026-12-11)

A recovery lane was spawned into this copy after a server restart killed
the Phase-3 lane mid-work (branch `feat/container-verify` at `703ad70`,
dirty = `Dockerfile`, `test_container_exec.py`, `test_runner.py`). During
the recovery audit the branch moved under it: commit `37d4c18` "Run policy
worker inside pinned replay image; prove three-way parity" (2026-12-11
01:43:39 UTC, author Salik Shah — **not** this recovery lane) committed
exactly that dirty state plus the `hetu-container.yml` trigger/step
change and §10 above. This section is the recovery lane's own audit and
re-run; §10's numbers were treated as claims to re-derive, not as
evidence. Nothing pushed.

**Audit of the pre-existing dirt, per file:**

- `hetu-subnet/runner/Dockerfile` (+5, correct): `COPY policy/ policy/`
  after `runner/`, before `requirements.txt`; build context is
  `hetu-subnet/` so `/hetu/policy/worker.py` is the path the tests exec.
  `CMD` deliberately unchanged (`replay_entrypoint.py`): the worker is
  invoked by command override through the test seam, not by changing the
  production entrypoint. Incomplete (residual, unchanged): the build-time
  import check still imports only `blake3, cryptography, jsonschema` —
  a broken `policy/` import would fail at test/runtime, not at build.
- `hetu-subnet/tests/test_container_exec.py` (+219, mostly correct, two
  defects found by execution): the `_child_argv` mock seam is the
  pre-existing `test_policy` seam, layering (worker FORBID/PERMIT+digest
  vs verifier ALLOW/REFUSE/ESCALATE+score) is stated honestly, and
  `skipUnless` docker+image matches Phase-2 convention (never
  fake-passes). Defect 1: parent timeout 10.0s on both worker sides —
  observed failing under load (below). Defect 2: the malformed-frame
  probe covered non-json + truncated but not oversize (design §2.5 lists
  oversize). Minor: `setUpClass.__func__` reuse works on CPython 3.11
  but rebuilds the replay fixture (one extra container replay) for the
  worker class — kept as-is.
- `hetu-subnet/tests/test_runner.py` (+1, correct): asserts the
  `COPY policy/ policy/` line in the Dockerfile text.
- Not in the initial dirt (arrived with `37d4c18`):
  `hetu-container.yml` gained `hetu-subnet/policy/**` in push/PR paths
  and a renamed step — correct and the only CI change needed: the
  existing step already runs the whole `test_container_exec` module, so
  the worker class is gated with no new step, and the fail-on-any-skip
  grep covers it. `hetu-ci.yml` needed (and received) **no change**: the
  whole `test_container_exec.py` module was already excluded there by
  Phase 2, so the offline zero-skip gate is untouched (198 offline
  tests).

**Fixes in this recovery commit (test-only, no production code):**
worker parity timeout 10.0s → 30.0s on both sides and probe parent
timeouts 10.0s → 30.0s (the deliberate 2.0s timeout-probe deadline is
unchanged; the timeout value does not enter the decision digest, so
parity semantics are unchanged), plus an oversize-frame subTest
(`policy worker failed: oversize_frame`). The scratch smoke harness
(`/tmp/opencode/hetu-work/smoke3.py`, outside the repo) got the same
30.0s bump for its re-run.

**Independent re-verification** (host python
`/tmp/opencode/hetu-work/venv311/bin/python`, CPython 3.11.14, verifier
closure — the Phase 1/2 triage-venv convention; image reused, see
below):

- Pre-fix module run at load average ~55 (2 cores): `Ran 11 tests in
  81.610s — FAILED (failures=1)`. The failure, verbatim shape:
  `test_worker_safe_permits_and_unknown_forbids` — container worker
  `{'decision': 'FORBID', 'reasons': ['policy worker failed: timeout'], …}`
  vs host worker `PERMIT` (`allow-fs-read` matched): the 10s parent
  deadline includes docker daemon startup, the child's own alarm does
  not. The same test in isolation passed (1 test, 5.162s, OK).
- Post-fix module run: `Ran 11 tests in 34.928s — OK` (zero skips,
  image present).
- `tests.test_policy tests.test_runner`: `Ran 46 tests in 4.302s —
  FAILED (failures=1)`, the single failure being the pre-existing host
  OOM flake (`test_worker_out_of_memory_forbids`: expected
  `policy worker failed: crash`, got `…: timeout`) — same as §10.
- Full discover: `Ran 209 tests in 51.137s — FAILED (failures=1,
  errors=1)` = Phase-2 baseline 202 + 7 new; error = pre-existing
  `bittensor==11.3.7` absence in `test_transport`; failure = the host
  OOM flake above. No skips recorded with the image present.
- Fresh `smoke3.py` re-run reproduces §10's three-way table exactly
  (deterministic values): W1 ALLOW/958900, W2 REFUSE/0, W3 REFUSE/0,
  W4 ESCALATE/658900, W5 ESCALATE/658900 reproduced=1000000, host and
  container replay verdicts identical in every row; host worker ==
  container worker full `as_dict()` (`FORBID`, digest
  `a74073b2c362ce188bb26537c2017c68c1f78d9208aba9760943137fe5c623b7` on
  the W-trace; safe PERMIT `09cec3c2e46b…973`; unknown FORBID
  `ab8ece388f6e…b8d`); W5 witness sha256
  `ef000d8fe0715a7fa695479d1ddc0b6fdb38a7c02bfbeed796b73642672e4996`
  byte-identical host-runner vs container-runner; replay triple match
  True; no leftover hetu containers; the 7 long-lived containers
  untouched (`Up 9 days` before and after).
- Probes re-observed: OOM → FORBID `crash` (1.816s); timeout → FORBID
  `timeout` (2.479s); non-json frame → FORBID `non-json frame`
  (0.953s); truncated frame → FORBID `truncated frame` (0.801s);
  oversize frame → FORBID `oversize_frame` (unittest only); read-only
  write via worker parent → FORBID `crash`, direct → exit 1,
  `OSError: [Errno 30] Read-only file system: '/hetu/evil'`.
  Mapping to Phase-1 probes: P1 maps partially (worker RLIMIT_AS
  256MiB inside the 512m cgroup, crash→FORBID; the cgroup exit-137
  kill remains Phase-1 evidence), P2 maps partially (worker
  alarm/RLIMIT_CPU/parent-kill, not the `--cpus 1` quota), P4 maps
  directly, P8 maps at the frame layer; P3/P5/P6/P7 do not map to the
  worker path and remain Phase-1 container-level evidence (§10).

**Image / disk:** no rebuild was performed by this lane. Disk at audit
time was 2.1G free (98% used; the brief's abort threshold is <2G free
for a build), so the image built by the dead lane was reused after
verifying its contents byte-for-byte against this working tree:
`sha256sum` inside `hetu-replay:verify`
(`sha256:d1f9ebe5bdc201473ba98092bd213b7955f6bc74750ac663440bcea70050fb5a`,
size 217,987,647) matched the host tree for every `policy/*.py`,
`runner/*.py`, `verifier/*.py`, `schemas/*.json` and
`requirements.txt`. A rebuild from the committed Dockerfile remains
the CI gate's job (`hetu-container.yml` builds it fresh).

**Residual gaps:** CI-green observation on GitHub (nothing pushed);
production `_child_argv` still spawns the host python (Phase 3 proves
the image/flags/entrypoint seam via the existing test mock — a
validator spawning docker itself is future work, by design no
production path changed); the build-time import check does not import
`policy.worker`; the timeout probe's killed `docker run` client can
leave its container running until its 5s sleep ends (`--rm` then
removes it; observed clean, and a `ResourceWarning` for the still-
running client subprocess may print); the host OOM-timing flake and
load-induced startup variance remain (30s mitigates, does not
eliminate); builders with empty `RepoDigests` still fail the
container gate closed (§9).

## 12. Build-time import check now covers `policy.worker` (2026-12-11)

Closes the residual named in §11. Before: `hetu-subnet/runner/Dockerfile`
at `fd2b397` lines 30-33 ran only
`python3 -c "import blake3, cryptography, jsonschema"` after pip install, so
a broken `policy/` import (missing `COPY policy/ policy/`, bad relative
import) passed the image build and failed only at runtime. After (lines
43-45, comment lines 30-42):

```
RUN pip install --no-cache-dir --requirement requirements.txt \
    && python3 -c "import blake3, cryptography, jsonschema" \
    && PYTHONPATH=/hetu python3 -S -c "import policy.worker"
```

The third-party check is unchanged (it needs site-packages, so no `-S`);
the new check mirrors the worker's exact run conditions — `python3 -S`
(no site-packages) with `PYTHONPATH=<project root>`, per
`policy/worker.py:86-87` (`_child_argv`) and `:90-95` (`_child_env`). The
import is transitive over the whole worker chain: `worker.py:37-38` →
`policy.bundle`/`policy.engine`; `engine.py:39,41` and `bundle.py:29` →
`verifier.verify_witness`. That chain is stdlib-only at import time (the
Phase-3 finding, re-verified): `verify_witness` loads blake3/cryptography/
jsonschema lazily (`_blake3`/`_crypto`/`_jsonschema`, lines 78-125) and
`canonicalise` is pure stdlib; `bundle.rehydrate` (lines 289-299) binds the
parent-supplied digest after a semantic check and never needs BLAKE3 in
the child. Import-time side effects audited, none worked around silently:
the only one is `worker.py:33-35` resolving the project root and inserting
it into `sys.path` (guarded, idempotent); there are no environment reads,
no stdin reads and no signal/rlimit setup at import (those live in
`_child_main`, lines 152-166, behind the `__main__` guard at 254-255).
Cost: host `-S` import ~0.9s wall / ~0.08s CPU on the loaded host;
in-image 1.479s wall; build RUN step 6.2s total, pip-dominated — well
under 10s, fully offline. `tests/test_runner.py`'s Dockerfile hardening
assertions gained both import-check substrings (nothing deleted).

**Negative proof** (scratch copy of the build context under
`/tmp/opencode/`, real tree never touched; scratch deleted afterwards,
real `policy/worker.py` verified plant-free): a planted
`import policy.nonexistent_xyz` at scratch `policy/worker.py:37` passed
pip install and the third-party import, then failed the build at the new
check — verbatim:

```
#12 6.693 Traceback (most recent call last):
#12 6.694   File "<string>", line 1, in <module>
#12 6.694   File "/hetu/policy/worker.py", line 37, in <module>
#12 6.694     import policy.nonexistent_xyz  # PLANT (scratch copy only)
#12 6.694     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
#12 6.694 ModuleNotFoundError: No module named 'policy.nonexistent_xyz'
#12 ERROR: process "/bin/sh -c pip install --no-cache-dir --requirement requirements.txt     && python3 -c \"import blake3, cryptography, jsonschema\"     && PYTHONPATH=/hetu python3 -S -c \"import policy.worker\"" did not complete successfully: exit code: 1
ERROR: failed to build: failed to solve: process "/bin/sh -c pip install --no-cache-dir --requirement requirements.txt     && python3 -c \"import blake3, cryptography, jsonschema\"     && PYTHONPATH=/hetu python3 -S -c \"import policy.worker\"" did not complete successfully: exit code: 1
docker build exit=1
```

**Images rebuilt** (disk 2.8G free before, above the <2G abort threshold;
2.7G after; tests reference `:verify` —
`tests/test_container_exec.py:46` default, `HETU_REPLAY_IMAGE` override —
so both tags were rebuilt): `hetu-replay:verify2` Id
`sha256:cc869025db2c566c96a773ea63b1e1bdee196874ce9057ccd7dfb599920da133`,
size 218,058,933; `hetu-replay:verify` Id
`sha256:404f74dec38ed6dcc4bdcde91c105a927d0d88e52a9f57ecf850c8ad98eff52d`,
size 218,058,933 (shared manifest
`sha256:b567bef9e1153bed5c266f353f8840468dbe45c7e6426f90fbf53abfbb907b3d`;
the `:verify` build reused the `:verify2` RUN layer from cache, so the
check executed once in the `:verify2` build and CI's fresh build will
re-execute it). Supersedes the §11 image
`sha256:d1f9ebe5bdc201473ba98092bd213b7955f6bc74750ac663440bcea70050fb5a`.

**Tests** (host python `/tmp/opencode/hetu-work/venv311/bin/python`,
CPython 3.11.14): `tests.test_runner` — `Ran 19 tests in 0.427s — OK`
(including the updated Dockerfile assertions);
`tests.test_container_exec` against the rebuilt `:verify` —
`Ran 11 tests in 25.977s — OK`, zero skips (11 baseline preserved);
full discover — `Ran 209 tests in 60.487s — FAILED (failures=1,
errors=1)`, identical to the §11 baseline (failure = pre-existing host
OOM flake `expected crash, got timeout`; error = pre-existing
`bittensor==11.3.7` absence in `test_transport`). The 7 long-lived
containers were untouched (`Up 9 days` before and after). Nothing pushed.

**Residual gaps:** the check proves import-time health only, not frame/
logic correctness (the container-exec suite covers that); production
`_child_argv` still spawns the host python (unchanged, §11); CI-green
observation on GitHub remains outstanding (nothing pushed).
