# Dirgha Witness replay harness — runs the recorded trace's rule evaluation with no
# network and no writable mounts, so the harness is the image, not the host.
#
# The base image MUST be pinned by digest before production use; a mutable tag
# would let the harness change silently between epochs. The production line
# looks like:  FROM <base>@sha256:<digest>
# To produce the digest:
#   docker pull python:3.11-slim
#   docker image inspect --format '{{index .RepoDigests 0}}' python:3.11-slim
# then replace the FROM line below with python:3.11-slim@sha256:<digest>.
# run_replay.py refuses any image reference without @sha256:, so an unpinned
# Dockerfile alone cannot reach production.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /dirgha-witness
COPY verifier/ verifier/
COPY schemas/ schemas/
COPY runner/ runner/
# policy/ is the isolated worker's code (policy/worker.py imports
# policy.bundle + policy.engine, which import verifier.verify_witness);
# it runs in this image under `python3 -S` exactly as on the host, so the
# worker-in-container parity gate exercises the same entrypoint.
COPY policy/ policy/
COPY requirements.txt .

# --no-cache-dir keeps no wheel cache in the image; the import checks fail
# the build early if a dependency is missing at runtime. The second check
# imports the isolated worker under the exact conditions it runs — `python3 -S`
# (no site-packages) with PYTHONPATH=/dirgha-witness, mirroring policy.worker's
# _child_argv/_child_env — so a missing COPY or a bad relative import in
# policy/ fails the build instead of only failing at runtime. The worker
# chain (policy.worker -> policy.bundle/policy.engine ->
# verifier.verify_witness.canonicalise) is stdlib-only at import time:
# verifier's third-party loaders are lazy and bundle.rehydrate binds the
# parent-supplied digest, so no third-party package is needed under -S.
# Importing policy.worker has one benign side effect: worker.py inserts the
# project root into sys.path (guarded, idempotent); it reads no environment
# and no stdin at import (the child entrypoint is __main__-guarded).
RUN pip install --no-cache-dir --requirement requirements.txt \
    && python3 -c "import blake3, cryptography, jsonschema" \
    && PYTHONPATH=/dirgha-witness python3 -S -c "import policy.worker"

# Drop to the unprivileged nobody UID/GID; run_replay.py passes the same IDs.
USER 65534:65534

# HEALTHCHECK is omitted deliberately: there is no long-lived process to probe.

# No network, read-only scenario mount, no capabilities: the miner supplies the
# scenario, nothing in it can fetch code or data at replay time.
CMD ["python3", "/dirgha-witness/runner/replay_entrypoint.py", "/scenario.json"]
