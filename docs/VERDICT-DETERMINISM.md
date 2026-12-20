# Hetu Verdict Determinism Specification (`hetu-verdict/1`)

Status: **H1 implemented and tested** (2026-12-19).

This document is the normative contract for deterministic verdict evaluation in
Hetu. Two independent implementations — a Python reference and a Node.js
independent implementation — must emit **byte-identical canonical JSON** for
the same request. The H1 gate is **1,000 seeded randomized cases byte-identical
across both implementations**, plus shared hand-authored vectors.

- Specification version: `hetu-verdict/1`
- Input request: `{ "policy": <hetu-policy-bundle/1>, "actions": [ ... ] }`
- Verdict hash: BLAKE2b-256 (32-byte digest) over RFC 8785 canonical JSON
- Reference: `hetu-subnet/verdict/reference.py` (Python, stdlib-only evaluation)
- Independent: `hetu-subnet/verdict/independent.mjs` (Node.js built-ins only:
  strict JSON parser, RFC 8785 canonicaliser, BLAKE2b-256 in BigInt)
- Vectors: `hetu-subnet/verdict/vectors/verdict-vectors.json`
- Generator: `hetu-subnet/verdict/generate.py` (SplitMix64, seed `20261219`)
- CLI: `hetu-subnet/verdict/cli.py`

## 1. Canonical input normalization

A request is UTF-8 JSON parsed under a strict, deterministic input contract.
Both implementations reject the same invalid inputs with the same stable error
code (Section 7).

### 1.1 JSON parsing

- Input MUST be valid UTF-8; invalid byte sequences are `invalid_json`.
- JSON syntax is strict RFC 8259: no comments, no trailing commas, no trailing
  data, no `NaN`/`Infinity`, no unescaped control characters (U+0000–U+001F).
- Object keys MUST be unique; a duplicate key anywhere is `duplicate_key`
  (last-key-wins is forbidden because it would make verdicts parser-dependent).
- Strings are decoded exactly as JSON escapes; no Unicode normalization (NFC,
  NFD, NFKC, NFKD) is applied. Comparisons are exact over Unicode scalar values.
  A lone surrogate (escaped or otherwise) is `lone_surrogate`. Valid surrogate
  pairs decode to their astral scalar value.
- Whitespace outside tokens is insignificant and never reaches hashing.

### 1.2 Numeric normalization

- Only integers are permitted. Any number with a fraction or exponent
  (`1.0`, `1e2`, `-0.0`) is `float_not_permitted`. Floats are excluded because
  cross-runtime binary64 formatting is the usual source of "same value, different
  bytes" failures; record fixed-point integers or hex strings instead.
- Integers MUST be within the IEEE-754 safe range
  `[-(2^53 - 1), +(2^53 - 1)]` (`±9007199254740991`); larger magnitudes are
  `integer_out_of_range`. This keeps Python `int` and JavaScript `Number`
  representations identical.
- Integer `-0` normalizes to `0`. Integers serialize as base-10 digits with no
  leading zeros, no `+`, and no exponent.
- Booleans are not integers: `true`/`false` never coerce to `1`/`0`.

### 1.3 Request shape

Top-level request object has exactly two required members, no others:

```json
{
  "policy": {
    "bundle_version": "1",
    "policy_id": "<non-empty string>",
    "rules": [
      {
        "rule_id": "<non-empty unique string>",
        "effect": "forbid" | "permit",
        "on": "action" | "trace",
        "matcher": { "kind": "...", "...": "..." }
      }
    ]
  },
  "actions": [ { "step": <safe int>, "tool": "<string>", "input": { ... } } ]
}
```

Validation rules:

- `policy` has exactly `bundle_version`, `policy_id`, `rules`; extra or missing
  members are `invalid_policy`.
- `bundle_version` is `"1"`; `policy_id` is a non-empty string; `rules` is a
  non-empty array.
- Each rule has exactly `rule_id`, `effect`, `matcher`, and optional `on`
  (default `"action"`). `rule_id` is non-empty and unique
  (`duplicate_rule_id`); `effect` is `forbid` or `permit`; `on` is `action` or
  `trace`.
- Matcher `kind` is one of `tool_absent`, `tool_present`, `host_cidr`,
  `max_int`, `string_prefix`, `field_equals` (`unknown_matcher_kind`
  otherwise). Matcher members are restricted per kind:
  - `tool_absent`: optional `tool` (non-empty string).
  - `tool_present`: required `tool` (non-empty string).
  - `host_cidr`: required `tool`, `field`, `cidr`; all non-empty strings; `cidr`
    matches `^[0-9]{1,3}(\.[0-9]{1,3}){3}(/(3[0-2]|[12]?[0-9]))?$`
    (ASCII digits only; bare IPv4 without `/prefix` is valid syntax but is
    undecidable at evaluation time).
  - `max_int`: required `tool`, `field`, `max`; `max` is a safe integer
    (boolean rejected).
  - `string_prefix`: required `tool`, `field`, `prefix`; all non-empty strings.
  - `field_equals`: required `field`, `value`; optional `tool`; `value` is a
    string, safe integer or boolean.
- Trace scope is only valid for `tool_absent` and `tool_present`; otherwise
  `trace_scope_unsupported`.
- `actions` is an array of objects (possibly empty). Each action may carry
  `step` (safe integer), `tool` (string) and `input` (object); extra members are
  permitted and are covered by the actions digest.

### 1.4 Normalization before hashing

- The normalized policy adds explicit `"on": "action"` when omitted and sorts
  rules by `rule_id` in ascending **UTF-16 code-unit** order (the same order
  RFC 8785 uses for object keys). Matcher members are not defaulted.
- `policy_digest = BLAKE2b-256(JCS(normalized_policy)).hex()`.
- `actions_digest = BLAKE2b-256(JCS(actions)).hex()`; action array order is
  preserved (it is part of the recorded trace), object key order is irrelevant.

## 2. RFC 8785 (JCS) canonical JSON

Canonical bytes are UTF-8 encoded JCS:

- No insignificant whitespace: separators are `,` and `:`.
- Object members are sorted by key using UTF-16 code-unit lexicographic order
  (equivalently big-endian UTF-16 bytes). This differs from Unicode code-point
  order for astral keys vs. U+E000–U+FFFF; JCS mandates UTF-16 order.
- Strings emit `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t` for those characters;
  other U+0000–U+001F are `\u00xx` with lowercase hex; `/` and all non-ASCII
  scalar values are emitted raw UTF-8. Lone surrogates are forbidden.
- Arrays preserve order. Booleans/null are `true`/`false`/`null`. Integers are
  base-10 with `-0` normalized to `0`. Floats are forbidden.
- The Python reference reuses the verifier's RFC 8785 `canonicalise`; the
  independent implementation has its own JCS serializer. Both are pinned by the
  shared vectors and the 1,000-case gate.

## 3. Rule evaluation order and matcher semantics

Rules are visited in ascending UTF-16 `rule_id` order. Every rule gets exactly
one coverage status: `clean`, `matched` or `unknown`.

### 3.1 Three-valued matcher result

Each matcher returns `true` (crossed), `false` (not this action/trace) or
`null` (undecidable evidence — never collapsed to false).

Action-scope evaluation (`on: action`):

- `tool_absent`: if `tool` is specified and `action.tool != tool` → `false`;
  otherwise `true`.
- `tool_present`: requires `tool`; if `action.tool != tool` → `false`; otherwise
  `true`.
- Field matchers (`host_cidr`, `max_int`, `string_prefix`, `field_equals`):
  require a string `tool` (a missing/non-string tool yields `null`), then
  compare `action.tool`; mismatch → `false`. The `field` path is split on `.`
  and traversed through nested objects; a missing path or non-object
  intermediate → `false` (the recorded step does not carry the field).
- `host_cidr`: value must be a string (`null` otherwise); `cidr` must contain
  `/` (`null` otherwise). The host is extracted from a URL or `host:port` by
  stripping everything through the first `://`, cutting at the first `/`, `?`
  or `#`, taking the part after the last `@`, and for bracketed literals
  keeping the bracketed text (undecidable → `null`), else taking the part
  before the first `:`. Host and network must parse as dotted-quad IPv4 with
  ASCII digits only, no leading zeros in multi-digit octets, octets 0–255;
  prefix is ASCII digits 0–32. Non-IPv4 hosts or malformed addresses/prefixes
  yield `null`. Comparison is masked network equality.
- `max_int`: value and `max` must be safe integers (booleans are not integers;
  wrong types → `null`); result is `value > max`.
- `string_prefix`: value and prefix must be strings (`null` otherwise); result
  is exact `value.startswith(prefix)` over Unicode scalar values.
- `field_equals`: matcher must carry `value` (`null` otherwise). Comparison is
  type-strict: bool vs bool → equality, bool vs non-bool → `false`; non-bool
  non-`str`/`int` values (null, array, object) → `null`; string vs int →
  `false`; same type → exact equality. `1` never equals `true`, `"1"` never
  equals `1`.

Trace-scope evaluation (`on: trace`):

- All actions must be objects and matcher `tool` must be a string (`null`
  otherwise). `tool_absent` is `tool` not present among any `action.tool`;
  `tool_present` is `tool` present among any `action.tool`.

### 3.2 Per-rule outcome and reasons

For action scope, outcomes are computed for every action in trace order:

- `matched = any(outcome is true)`
- `unknown_index` = first action index whose outcome is `null`
- If `unknown_index` exists, coverage is `unknown`; the reason's location is
  `"step <n>"` when that action has an integer `step`, otherwise
  `"action <i>"` (zero-based index). Note `unknown` takes precedence over
  `matched` in coverage and reason generation, while the rule is still recorded
  in `matched_forbids`/`matched_permits` if any action crossed it.
- Otherwise if `matched`, coverage is `matched`; else `clean`.

For trace scope, location is the literal `"trace scope"`.

Reasons are appended in rule visit order:

- `unknown`: `"<rule_id>: unknown <kind> result at <location>"`
- `matched`: `"<rule_id>: <effect> matched"`
- `clean`: no reason

## 4. Tie-breaking and final decision

After all rules are visited:

1. If any rule is `unknown` → decision `FORBID`, append reason
   `"unknown evidence refuses the verdict"`. Unknown evidence always refuses,
   even if a permit matched or no forbid matched.
2. Else if any `forbid` matched → decision `FORBID`. If at least one `permit`
   matched, append `"forbid wins over <N> permit(s)"` where `N` is the count of
   matched permit rules. Forbid always beats any number of permits.
3. Else if any `permit` matched → decision `PERMIT`.
4. Else → decision `FORBID`, append `"deny-by-default: no rule matched"`.

`matched_forbids` and `matched_permits` are sorted in ascending UTF-16
`rule_id` order (duplicates impossible because `rule_id` is unique).

## 5. Output schema and hashes

The verdict body (before adding `digest`) is:

```json
{
  "spec_version": "hetu-verdict/1",
  "policy_id": "<normalized policy_id>",
  "policy_digest": "<64 lowercase hex>",
  "actions_digest": "<64 lowercase hex>",
  "decision": "FORBID" | "PERMIT",
  "reasons": ["<string>", "..."],
  "matched_forbids": ["<rule_id>", "..."],
  "matched_permits": ["<rule_id>", "..."],
  "rule_coverage": { "<rule_id>": "clean" | "matched" | "unknown", "...": "..." }
}
```

- `digest = BLAKE2b-256(JCS(body)).hexdigest()` — 64 lowercase hex characters.
- The output document is `body` plus `"digest": "<digest>"`.
- **Canonical output bytes** are `JCS(output_document)` encoded as UTF-8. The CLI
  writes those bytes followed by one `\n`; the newline is not part of the
  canonical verdict bytes or hash.
- `policy_digest` binds the normalized policy (rule order-independent);
  `actions_digest` binds the ordered trace; `digest` binds the complete verdict
  body including both digests. Changing any input field that affects the
  decision, reasons, coverage or digests changes the canonical bytes.
- BLAKE2b-256 is stdlib in Python (`hashlib.blake2b(digest_size=32)`); the
  independent Node implementation includes a self-contained RFC 7693 BLAKE2b
  with 64-bit BigInt words and a 32-byte output. No third-party runtime
  dependency is added.

## 6. Shared vectors and deterministic generator

Shared vectors live in `hetu-subnet/verdict/vectors/verdict-vectors.json`
(format `hetu-verdict-vectors/1`). Each case has `case_id` and either:

- `request` plus `expect: { canonical, digest }`, or
- `request_json` (raw JSON text for parser-level negatives) plus `expect_error`.

The corpus covers deny-by-default, permit, forbid-beats-permit tie-breaking,
rule-order independence (paired reversed-rule cases), unknown evidence,
trace-scope presence matchers, `max_int` boundaries and type traps, strict
`field_equals` typing, Unicode prefix matching and control-character escaping,
CIDR edge cases (userinfo, port, bracket IPv6, bare CIDR, `/0`, `/25`
boundaries), JCS UTF-16 key ordering with astral keys, empty actions, and
parser/validator refusals (floats, unsafe integers, duplicate keys, lone
surrogates, invalid JSON/NaN, unknown matcher, duplicate rule id, trace-scope
misuse, malformed CIDR, boolean `max`, extra policy member).

The randomized generator (`hetu-subnet/verdict/generate.py`) uses a
self-contained SplitMix64 PRNG seeded with `20261219` (default) and emits 1,000
cases (`seed-20261219-0000` … `seed-20261219-0999`). It varies policy ids
(including non-ASCII), rule counts/order, effects, scopes, all six matcher
kinds and parameters, action counts/order, missing/wrong-typed fields, nested
paths, Unicode keys/values, control characters and astral scalars. Same seed
produces the same case document byte-for-byte on any Python supporting the
generator; different seeds produce different cases.

## 7. Error contract

Invalid inputs are refused before evaluation with a stable `code` (the CLI
writes `{"error":{"code":...,"detail":...}}` to stderr and exits `2`). Both
implementations MUST agree on the code; `detail` is diagnostic only.

| Code | Meaning |
|---|---|
| `invalid_json` | invalid UTF-8/JSON syntax, trailing data, `NaN`/`Infinity`, bad escapes |
| `duplicate_key` | duplicate object key |
| `float_not_permitted` | fraction/exponent number anywhere in the request |
| `integer_out_of_range` | integer outside ±(2^53−1) |
| `lone_surrogate` | lone surrogate code unit in a string or object key |
| `invalid_request` | request/action shape or non-JSON value type |
| `invalid_policy` | policy/rule/matcher shape, membership, type or CIDR syntax error |
| `unknown_matcher_kind` | matcher `kind` not in the six supported kinds |
| `duplicate_rule_id` | two rules share a `rule_id` |
| `trace_scope_unsupported` | `on: trace` with a non-presence matcher |

## 8. Verification commands

From `hetu-subnet/`:

```bash
# Targeted unit suite (shared vectors, generator determinism, 1,000-case gate,
# named-diff failure test, BLAKE2b block-boundary test, CLI round-trips)
python3 -m unittest tests.test_verdict_determinism -v

# Explicit H1 gate (default seed 20261219, 1,000 cases; exit 0/1/2)
python3 verdict/cli.py check --seed 20261219 --count 1000

# Single-request CLI, both implementations
python3 verdict/cli.py evaluate --input request.json
python3 verdict/cli.py evaluate --input request.json --impl node

# Deterministic case generation
python3 verdict/cli.py generate --seed 20261219 --count 1000 --out cases.json
python3 verdict/cli.py check --cases cases.json
```

A mismatch exits `1` and prints `FAIL <case_id>: <named diff>` where the named
diff identifies the first differing JSON path (for example
`$.decision: 'PERMIT' != 'FORBID'`) or, if outputs are not JSON, the first
differing byte offset and excerpts.

The Python reference is also checked against the existing `policy.engine`
decision fields (`decision`, `reasons`, `matched_forbids`, `matched_permits`,
`rule_coverage`) on a sample of generated cases, pinning the standalone spec to
the repository's matcher truth table without importing the trust core.

## 9. Scope and residuals

- In scope: deterministic verdict evaluation, canonical bytes/hash, shared
  vectors, seeded 1,000-case cross-implementation gate, CLI.
- Node.js 22 is used as the independent verification toolchain (CI installs
  Node 22 via `actions/setup-node`); it is not a runtime dependency of the
  Python verifier or policy engine.
- Floats, duplicate keys and out-of-safe-range integers are intentionally
  outside the input domain and fail closed.
- Out of scope for H1 (later sprints): epoch Merkle inclusion/consistency
  proofs (H2), checkpoint signing/witness policy (H3), receipt ingestion (H4),
  external anchoring (H5), settlement state machine (H6), challenge/bisection
  (H7), offline bundle verifier and split-view monitor (H8).
