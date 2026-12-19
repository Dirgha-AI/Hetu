# Bonded challenge window and deterministic bisection (H7)

`hetu-subnet/ledger/challenge.py` adds the dispute path over a multi-rule
verdict. It is offline and deterministic: no host clock, no network, no new
dependencies.

## Challenge window

A verdict carries `issued_at` (integer Unix seconds) and, optionally,
`challenge_window_s` (default `3600`). Its challenge window is the inclusive
range:

```
[issued_at, issued_at + window_secs]
```

`open_challenge(verdict, challenger=..., bond=..., challenged_rules=...,
now=..., window_secs=...)` takes the clock time explicitly as `now`. A
challenge is refused when:

- `now < issued_at` (not open yet) or `now > issued_at + window_secs`
  (expired / late);
- `bond` is not a positive integer;
- `challenged_rules` is malformed, has duplicate `rule_id`s, or contains a
  non-canonical value.

The returned record stores the window bounds, bond, canonical challenger
rules and a BLAKE3 digest over the whole body (`challenge_digest`).
`verify_challenge` recomputes the digest and checks the window placement, so
editing any field is refused.

## Deterministic bisection

`bisect_dispute(original_rules, challenged_rules)` resolves a multi-rule
disagreement to exactly one rule:

1. Both rule sets are validated and sorted by `rule_id` (then rule digest),
   so the result is independent of input order.
2. A rule is disputed when its `decision` is present on one side only or
   differs between the two sides.
3. The sorted union is halved repeatedly. Each probe asks whether the left
   half contains a disputed rule; if so the left half is kept, otherwise the
   right half. When both halves are disputed the left (lexicographically
   smaller rule id) half wins, which is the deterministic tie-break.
4. The range shrinks by at least half per probe, so the loop terminates in at
   most `ceil(log2(n))` steps for `n` rules (`bound` is recorded alongside
   `step_count` and the probe transcript).

The result includes the chosen rule's original and challenged forms and a
`bisection_digest`. `verify_bisection` recomputes and compares the whole
record.

## Resolution and bonds

`resolve_challenge(challenge, target_verdict, authoritative_verdict, now=...)`
runs bisection, then compares the authoritative decision on the chosen rule
with the two parties:

| Outcome | Condition | Bond | Verdict |
| --- | --- | --- | --- |
| `OVERTURNED` | authoritative matches the challenger | returned in full (`returned == bond`, `slashed == 0`) | replacement verdict emitted with `supersedes == digest(target_verdict)` |
| `UPHELD` | authoritative matches the original | slashed in full (`returned == 0`, `slashed == bond`) | original verdict remains; no replacement |

An authoritative decision that matches neither party is refused. The
resolution stores the authoritative verdict, bisection record, bond
settlement, replacement verdict (when overturned) and a `resolution_digest`.
`verify_resolution` re-runs the whole computation and refuses any drift.

## Superseded verdict anchoring

`supersession_from_resolution(resolution, epoch=...)` builds a record for an
overturned resolution containing the superseded verdict digest, replacement
verdict digest, challenge digest, resolution digest, rule id, epoch and a
self-digest.

`build_challenge_head(epoch=..., netuid=..., verdicts=..., supersessions=...,
issued_at=..., private_key_hex=..., prev_head_digest=...)` extends the signed
epoch head body with a canonical `supersessions` list. Because the head
signature and `head_digest` cover every body member, and the anchor payload
commits `head_digest`, anchoring the head anchors the supersession. The
replacement verdict itself is a leaf in the epoch's Merkle tree.

`verify_supersession_chain(heads, verdicts_by_epoch, head_key=..., anchor=...)`
verifies offline:

- signatures, epoch continuity, monotonic tree size and `prev_head_digest`
  via `ledger.head.chain_heads`;
- each epoch's verdicts against its `verdicts_digest` and RFC 6962 root;
- every supersession record's self-digest, epoch, replacement verdict in the
  same epoch, and superseded verdict earlier in the chain;
- the optional anchor against the last head, with an optional pinned head
  key.

`verify_bundle` verifies a JSON bundle (`hetu-challenge-bundle/1`) containing
the target verdict, challenge, resolution, optional supersession, and
optional anchored head chain offline.

## CLI

```bash
cd hetu-subnet
python3 ledger/challenge.py bisect --verdict v.json --challenged rules.json
python3 ledger/challenge.py open --verdict v.json --challenged rules.json \
    --challenger 5Hotkey --bond 500 --now 1700000010 --out challenge.json
python3 ledger/challenge.py resolve --verdict v.json --challenge challenge.json \
    --authoritative auth.json --now 1700000020 --out resolution.json
python3 ledger/challenge.py anchor --epoch 8 --netuid 12 \
    --verdicts v8.json --supersessions supersessions.json \
    --issued-at 1700000030 --key-file ed25519.key --out 8.head.json
python3 ledger/challenge.py verify --bundle bundle.json --head-key <hex>
```

Exit codes: `0` accepted, `2` usage/unreadable input, `3` refused.

## Scope

This slice builds and verifies challenge records and anchored heads offline.
It does not broadcast anchors, run an interactive multi-round bisection
protocol between remote parties, or transfer bond funds on chain; bond
settlement is recorded deterministically in the resolution.
