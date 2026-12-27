# External anchor client (HET-04)

`dirgha-witness anchor` submits an epoch anchor hash to an external service and verifies
the answer locally. There are two verbs:

```bash
dirgha-witness anchor timestamp --url https://tsa.example/ --head 7.head.json
dirgha-witness anchor log       --url https://log.example/submit --head 7.head.json
dirgha-witness anchor timestamp --url https://tsa.example/ --digest <64 hex> --dry-run
```

The command is the repository script `hetu-subnet/dirgha-witness`; run it from the repository root as `python3 hetu-subnet/dirgha-witness anchor ...`. The PyPI package `hetu` is unrelated to this project.

`--head` hashes the 76-byte `H1` payload from `ledger.anchor` with BLAKE3;
`--digest` accepts an already-computed 32-byte hash. `--dry-run` prints the
exact method, URL, headers, base64 body and parsed fields, and never
constructs a transport.

Exit codes: `0` verified, `1` the service answered but the proof was refused,
`2` usage, unreadable input, transport or operational failure.

## Transport

Every call goes through one injected callable:

```python
Transport = Callable[[HttpRequest], HttpResponse]
```

Production uses `ledger.net.UrllibTransport` (stdlib `urllib` + `ssl`, TLS
verification on, one attempt). Tests pass a fake. There is no fallback from an
injected transport to the network, and **no retry**: a mutating submit is
attempted exactly once. An optional `--idempotency-key` travels in the body
and the `Idempotency-Key` header so an operator can retry by hand; the client
still does not retry on its own.

## RFC 3161 (`timestamp`)

The client POSTs `application/timestamp-query` (v1 `TimeStampReq`, SHA-256
imprint, random 63-bit nonce, `certReq TRUE`) and accepts only
`application/timestamp-reply` with PKIStatus `granted` or `grantedWithMods`.

Verification, all with the standard library, checks:

- the TSTInfo `messageImprint` equals the submitted digest;
- the response nonce echoes the request nonce;
- the token is CMS `SignedData` containing a TSTInfo;
- the signer certificate is embedded, valid at `genTime`, and carries the
  `id-kp-timeStamping` extended key usage;
- the signed attributes bind the TSTInfo content type and `messageDigest`;
- the RSA PKCS#1 v1.5 signature verifies over the DER `SET OF` attributes.

`--tsa-cert-sha256` pins one or more TSA certificate fingerprints. Without a
pin the proof is internally consistent but reports `signer_trusted: false`;
it is never presented as identity-verified. ECDSA and RSA-PSS tokens raise
`UnsupportedAlgorithmError` rather than being accepted on a guess.

The committed fixture `tests/fixtures/anchoring/rfc3161_reply.b64` is a real
reply produced by an offline OpenSSL TSA for a throwaway test certificate.

## Append-only log (`log`)

Request (`application/json`):

```json
{"anchor_hash": "<64 hex>", "schema": "hetu-log-submit/1"}
```

A 200 reply is an inclusion promise:

```json
{"schema": "hetu-log-promise/1", "anchor_hash": "...", "log_id": "...",
 "ticket_id": "...", "log_index": 0, "tree_size": 1,
 "root_hash": "<64 hex>", "submitted_at": 0,
 "checkpoint": {"origin": "...", "tree_size": 1, "root_hash": "...",
                "issued_at": 0, "signature": "<128 hex>",
                "log_pubkey": "<64 hex>"}}
```

The promise must echo the submitted hash and carry coherent coordinates
(`0 <= log_index < tree_size`, 64-hex root). A checkpoint signature is
verified with Ed25519 over
`b"hetu-log-checkpoint/1\n" + canonical_json({origin, tree_size, root_hash, issued_at})`.
A signature with no key, an invalid signature, a checkpoint that disagrees
with the promise, or a pinned key that does not match all fail closed.
`--log-key LOG_ID=HEX` pins the signer. Without a checkpoint the result is an
unsigned promise (`checkpoint_signed: false`), reported as such, never as a
proof.

## Failure classes

All refusals derive from `AnchorClientError`:

| Class | Meaning |
| --- | --- |
| `TransportError` / `TransportTimeoutError` | request failed or timed out |
| `HttpStatusError` | non-200 status |
| `ContentTypeError` | wrong media type |
| `MalformedReplyError` | not valid DER/JSON for the protocol |
| `DigestMismatchError` | reply commits to a different hash |
| `NonceMismatchError` | replay protection does not bind |
| `VerificationError` | signature, certificate or checkpoint failed |
| `UnsupportedAlgorithmError` | algorithm not supported, refused |

## What remains unverified without a live service

The suite is offline and proves parsing, binding and failure behaviour against
a recorded reply and a fake transport. These are **not** exercised here:

- a live TSA's TLS chain, redirects, rate limits and clock skew;
- a live log's real checkpoint format and inclusion-proof retrieval (this
  client verifies the promise, not a later inclusion proof);
- certificate-chain building to a public root (only the leaf signature,
  validity, EKU and optional pin are checked);
- ECDSA/RSA-PSS TSA tokens (explicitly unsupported);
- retry/idempotency behaviour of a real backend beyond sending the key.

Run one `--dry-run` and then one real submit against the chosen service before
relying on `signer_trusted` or a pinned log key in production.
