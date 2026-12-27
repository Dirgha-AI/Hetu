# Security policy

## Reporting a vulnerability

Email **hello@dirgha.ai** with `SECURITY` in the subject line. Do not open a
public GitHub issue for a suspected vulnerability.

Include the affected version or commit, the component (`attestation`,
`verifier`, `ledger`, `policy`, `monitor`, `runner`, `subnet`), a minimal
reproduction, and the impact you believe it has. If you have a proof of
concept, attach it; do not include production secrets or personal data.

## What to expect

- Acknowledgement within **48 hours**.
- A remediation status update within **14 days**.
- Credit in the fix commit or changelog when you want it.

There is no bug bounty programme. Reports are handled by the maintainers; an
independent security audit has not been performed yet (see
[`docs/known-limits.md`](docs/known-limits.md)).

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes (current source line) |

## Scope

In scope: the code in this repository — the witness verifier, the in-toto
attestation layer (DSSE, Statement, predicates, bundles, policy verification),
the ledger and receipt modules, the monitor, the replay runner and the
transport tier.

Out of scope: vulnerabilities in third-party dependencies (report them
upstream; the hash-pinned lock and `pip-audit` job track them), the unrelated
PyPI package named `hetu`, and findings that require a compromised operator
key or host (the trust model assumes operator-held Ed25519 keys are secret).

## Handling secrets

Never paste private keys, API tokens or customer data into an issue, a pull
request or a report. Test keys in `tests/` and `conformance/` are public
RFC 8032 test vectors and must never be used outside tests.
