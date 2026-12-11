# Native witness minting v1 — runbook (E10 Layer 2)

Minimal Layer-2 minting path: lokahi bundle → IR (Layer-1 adapter) →
native `hetu-witness/1` + `hetu-policy/1` for the ONE attested family
(`tool_not_in_manifest:<tool>` → `tool_absent`), verified ALLOW under
pinned trust by the patched verifier (branch `fix/cr-h05-trust-root`,
CR-H05/H06: manifest signature verified under the pinned root key).
Everything else is do-not-mint, explicitly. Design:
`/root/NATIVE-WITNESS-DESIGN-2026-12-11.md` (§1 field spec, §4 TR-1..TR-9,
§8 defaults). Code: `hetu-subnet/verifier/mint_witness.py`; tests:
`hetu-subnet/tests/test_mint.py`.

## Scope (v1 limits)

- Single org Ed25519 issuer (= `trust.root_key`), separate miner key.
  No FROST as policy signer. No backfill of declared texts.
- Mintable: exactly one `tool_absent` rule for the attested tool, and
  only when the tool is absent from the lokahi manifest tool table
  (closed-world premise). Declared text (authored one-liner):
  `tool <tool> is not in the signed manifest`.
- Signing recipe mirrors the verifier exactly: digest = BLAKE3-256 over
  RFC 8785 canonical body minus `signature`
  (`hetu-subnet/verifier/verify_witness.py:193-196` `witness_digest`),
  sig = Ed25519 over the digest bytes (`sign_witness` :242-260; policy
  signer is the production form of `tests/test_verifier.py:94-110`).
- Epoch 0, single-epoch trust window [0,0], rotation_counter 0,
  netuid 0 = offline dev label (design §8 Q2 default a).

## SS58 handling (decision)

Schema fields exist (`witness.schema.json:264-268` pattern
`^[1-9A-HJ-NP-Za-km-z]{47,48}$`; policy `issuer_hotkey` minLength 48,
`manifest.schema.json:32-36`) but no SS58 library is in
`requirements.txt` and the verifier validates the regex only (design
D8). Per the v1 design placeholder policy: **hotkeys are caller-supplied
TEST regex-shaped placeholders, checksum is NOT validated and no checksum
logic is invented.** The minter enforces the regex (48 chars for the
issuer so one value satisfies both schemas) and ships no default hotkey.
Real sr25519 ↔ Ed25519 registry binding (design §3.2) is out of scope.

## Reviewer commands (all outputs to scratch, keys never in repo)

```bash
# from repo root, deps: pip install -r hetu-subnet/requirements.txt
PY=python3
mkdir -p /tmp/mint-keys /tmp/mint-out

# 1. TEST-ONLY throwaway keys (cryptography; chmod 600; never commit)
$PY - <<'EOF'
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
for name in ("issuer", "miner"):
    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw,
                             serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)
    p = "/tmp/mint-keys/%s.key" % name
    open(p, "w").write(raw.hex() + "\n"); os.chmod(p, 0o600)
    open("/tmp/mint-keys/%s.pub" % name, "w").write(pub.hex() + "\n")
EOF

# 2. Regenerate ONE attested bundle -> IR via the Layer-1 adapter
#    (lokahi-adapter checkout, branch feat/hetu-adapter; uses its shipped
#    test fixture forbidden_tool_absent_bundle, drop_all_records pattern)
(cd /path/to/lokahi-adapter && $PY -c "
import json, sys
sys.path.insert(0, 'tests')
from test_hetu_ingest import forbidden_tool_absent_bundle
json.dump(forbidden_tool_absent_bundle(),
          open('/tmp/mint-out/bundle-attested.json', 'w'), indent=2, sort_keys=True)
" && $PY -m tools.hetu_ingest \
    /tmp/mint-out/bundle-attested.json --out /tmp/mint-out/ir-attested.json)

# 3. Mint policy + witness + trust (exit 1 + refuse[code] = do-not-mint)
$PY hetu-subnet/verifier/mint_witness.py mint \
  --ir /tmp/mint-out/ir-attested.json \
  --issuer-key /tmp/mint-keys/issuer.key --miner-key /tmp/mint-keys/miner.key \
  --expected-miner-pub "$(cat /tmp/mint-keys/miner.pub)" \
  --issuer-hotkey "1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  --miner-hotkey "1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" \
  --model-id "test/lokahi-mint-v1" \
  --container-digest "sha256:abababababababababababababababababababababababababababababababab" \
  --epoch 0 --nonce 7 --netuid 0 \
  --out-policy /tmp/mint-out/policy.json \
  --out-witness /tmp/mint-out/witness.json \
  --out-trust /tmp/mint-out/trust.json

# 4. Verify ALLOW under pinned trust (needs a disjoint prior corpus)
printf '[[{"tool":"read_meter","input":{}}]]' > /tmp/mint-out/prior.json
$PY hetu-subnet/verifier/verify_witness.py verify \
  --witness /tmp/mint-out/witness.json \
  --manifest /tmp/mint-out/policy.json \
  --prior /tmp/mint-out/prior.json \
  --trust /tmp/mint-out/trust.json --replay-run
# expect: decision: ALLOW, exit 0, trust_root PASS (pinned)

# 5. Tests
$PY hetu-subnet/tests/test_mint.py
$PY hetu-subnet/tests/test_verifier.py
$PY hetu-subnet/tests/test_rotation.py
```

Negative legs (automated in `test_mint.py`): tampered
`boundary.declared` → REFUSE (`digest`, or `boundary_binding` when
re-signed); wrong miner key claiming the honest pubkey → REFUSE
(`signature`); self-consistent wrong-key witness → REFUSE
(`signature`, when `miner_key` is pinned — see below); forged epoch
head → REFUSE (anchor, when `head_key` is pinned); wrong pinned
root → REFUSE (`trust_root`).

## Signer pinning (TR-5 miner, TR-6 head) + remaining residuals

Trust file (`--trust`): `{"root_key": hex, "min_rotation": int}` plus
optional `"miner_key": hex`, `"head_key": hex`, and `"issuer_hotkey":
48-char SS58 string` (TR-4). Mint emits `root_key`, `min_rotation`,
and `issuer_hotkey`; add `miner_key`/`head_key` to pin witness/
epoch-head signers (heads: `anchor.py --verify --trust <file>`).
Pinned: embedded pubkey/`signer` is a hint only — signature MUST
verify under the pin bytes (REFUSE `signature` / anchor "pinned
head key"); when present, `issuer_hotkey` must equal the policy
hotkey (REFUSE `trust_root`, before the pinned-signature check);
malformed pin REFUSEs fail-closed. Witness<->policy hotkey equality
(TR-4a) is unconditional (`manifest_binding`), pin or no pin.
Absent pin: legacy behaviour exactly (TOFU / structural-only
heads). Shape only — no SS58 checksum/registry binding (deferred
genesis (c)); never claim "SS58-verified issuer". Residuals, not
fixed here: transparency chain pin threading, G1.

TR-9 floor: `min_rotation` is the rotation floor — a manifest below
it REFUSEs at `trust_root`, a supplied trust file with missing/
malformed `min_rotation` REFUSEs, and no trust file at all is the
legacy TOFU path. `--rotation-floor-state <state.json>` (verifier CLI
and subnet validator `--help`) makes the floor monotonic across
trust files/restarts; absent it, only the presented file's floor applies.

## Policy schema validation (TR-8)

`verify()` now schema-validates the held `hetu-policy/1` against
`schemas/manifest.schema.json` (check `policy_schema`, mirroring the
witness `schema` check) immediately after the witness schema check and
before any manifest-binding/trust check reads policy fields, so a
malformed held policy — missing required fields (including `signature`),
wrong field types, unknown matcher kinds, or a bad `trust` block shape —
REFUSEs fail-closed at score 0 with a named `policy_schema: …` reason
instead of crashing or ALLOWing; well-formed policies (mint-v1 output
and the `test_verifier` fixture) record `policy_schema` PASS and verify
exactly as before, with no held policy still refusing at
`manifest_binding`.

TR-7 authenticated rotation: trust file may add v2 pins `genesis_root_key`,
`genesis_ceremony_digest`, `ceremony_tip_digest`, `recovery_root_key` (single
standby, Q1(b); differs from `root_key`/`genesis_root_key`), `steward_keys[]`,
`trust_version` 1|2; present-but-malformed REFUSEs at `trust_root`, absent = legacy.
Validator-held sidecar `rotation-ceremonies.json` (JSON array of
`hetu-rotation-ceremony/1`, schema `schemas/rotation-ceremony.schema.json`; never
in the manifest, never miner-supplied) is passed `--ceremonies <path>` (verifier
and subnet validator; missing/malformed file = exit 2). With `genesis_root_key`
pinned (Tier A) `verify` walks genesis→current after `trust_root`, before
structural `rotation_chain`: `previous_record_digest` linkage, old-root
cross-signature under previous chain bytes + new-root countersignature,
head-witness mandatory when `head_key` pinned (Q2(a), genesis excepted), recovery
needs recovery+new (+head when pinned) and no old-root sig (no standby pin ⇒
REFUSE), floor after signatures, final root = pinned root, TR-9 bump deferred
until the ceremony passes. No genesis pin ⇒ legacy "rotation not authenticated"
(Tier B: "chain-internal only; genesis unpinned") — never authenticated.

## Production profile (TR-3): `--require-trust`

Production verify/grade passes `--require-trust` with `--trust`
(verifier CLI and subnet validator, grade and serve): `trust=None`
REFUSEs at `trust_root` ("production profile requires --trust (no
silent TOFU)"), score 0, including legacy no-trust-block manifests.
With `--trust` supplied, pinning/floor semantics are unchanged
(absent/unreadable/malformed trust file REFUSEs as before). Omit
`--require-trust` (default) only for legacy/demo: labelled TOFU
self-pinned path exactly as before — not a settlement-grade ALLOW.
