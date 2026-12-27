# Attestation example

A signed Dirgha receipt wrapped in an in-toto Statement + DSSE envelope, a
policy that requires it, and the verification result. The key is the public
RFC 8032 test vector — never use it outside examples and tests.

```bash
cd hetu-subnet
python3 dirgha-witness inspect ../examples/attestation/receipt.intoto.json --json
python3 dirgha-witness verify \
  --bundle ../examples/attestation/receipt.intoto.json \
  --policy ../examples/attestation/policy.json \
  --now 1798373100 --json
```

Files:

- `receipt.json` — `hetu-receipt/1` envelope signed by the example key.
- `receipt.intoto.json` — DSSE envelope over the in-toto Statement whose
  predicate is the receipt (`https://dirgha.ai/attestation/receipt/v1`).
- `policy.json` — `dirgha-attestation-policy/1` requiring the receipt
  predicate, the example signer, the receipt's SHA-256 subject digest and a
  `max_age_s` of one day.
- `verify-result.json` — the deterministic result of `verify --json` at
  `--now 1798373100` (2026-12-27T12:05:00Z).
