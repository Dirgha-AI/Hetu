<div align="center">
  <img src="assets/banner.png" alt="Dirgha Witness verifies signed counterexamples and reproduces verdicts" width="100%">

# Dirgha Witness (Hetu) — moved to Lokahi

**Frozen 28 December 2026. The witness module now lives in [Dirgha-AI/lokahi](https://github.com/Dirgha-AI/lokahi) as `lokahi.witness`.**

</div>

Dirgha Witness is the adjudication module of Dirgha: it verifies signed, minimal counterexamples that show an agent crossed a rule declared in a signed policy manifest. Dirgha is security, control and payment infrastructure for enterprise agents and robots.

Frozen at Version 0.1.0 on 28 December 2026. The module was folded into Lokahi as the internal package `lokahi.witness` (source: `tools/witness/`). It ships in the same wheel, the same CI run and the same release commit as the rest of Lokahi, so every receipt Lokahi emits is verified in the same CI run, under the same schema version, from the same release commit.

This repository is kept public and read-only as a historical record. No further changes are planned here; open issues and pull requests in [Dirgha-AI/lokahi](https://github.com/Dirgha-AI/lokahi).

## Where things are now

| This repository | Lokahi |
| --- | --- |
| `hetu-subnet/verifier/` | `tools/witness/verifier/` (`lokahi.witness.verifier`) |
| `hetu-subnet/ledger/` | `tools/witness/ledger/` (`lokahi.witness.ledger`) |
| `hetu-subnet/attestation/` | `tools/witness/attestation/` (`lokahi.witness.attestation`) |
| `hetu-subnet/policy/` | `tools/witness/policy/` (`lokahi.witness.policy`) |
| `hetu-subnet/monitor/` | `tools/witness/monitor/` (`lokahi.witness.monitor`) |
| `hetu-subnet/ir/` | `tools/witness/ir/` (`lokahi.witness.ir`) |
| `hetu-subnet/verdict/` | `tools/witness/verdict/` (`lokahi.witness.verdict`, including the independent Node.js validator) |
| `hetu-subnet/conformance/` | `tools/witness/conformance/` (`lokahi.witness.conformance`) |
| `hetu-subnet/cli/` | `tools/witness/cli/` (`lokahi-witness` console script) |
| `hetu-subnet/runner/` | `tools/witness/runner/` (`lokahi.witness.runner`) |
| `hetu-subnet/schemas/` | `tools/witness/schemas/` (`lokahi.witness.schemas`) |

The subnet and settlement code in `hetu-subnet/` is archive-only and was not folded into Lokahi. FROST threshold signing and formal verification are deferred.

## Migration

Install from Lokahi with the `witness` extra:

```bash
pip install "lokahi[witness]"
lokahi-witness version
lokahi-witness witness verify --witness w.json --manifest m.json --trust trust.json --prior prior.json --replay-run --strict --json
```

Python imports move from top-level modules to the `lokahi.witness` package:

```python
# before
from verifier.verify_witness import verify
# after
from lokahi.witness.verifier.verify_witness import verify
```

Wire formats are unchanged: `hetu-witness/1`, `hetu-policy/1`, `hetu-receipt/1`, `hetu-verdict/1`, `hetu-rotation-ceremony/1` and `hetu-revocation/1` keep their schema identifiers. A `dirgha.witness.v1` adapter (bounded evidence only) is available at `lokahi.witness.adapter`.

The PyPI package named `hetu` is unrelated to this project.

## Links

- **New home:** [github.com/Dirgha-AI/lokahi](https://github.com/Dirgha-AI/lokahi)
- **Witness documentation:** [`docs/WITNESS.md`](https://github.com/Dirgha-AI/lokahi/blob/main/docs/WITNESS.md)
- **Security:** [`SECURITY.md`](SECURITY.md) — email [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject
- **Dirgha:** [github.com/Dirgha-AI/dirgha](https://github.com/Dirgha-AI/dirgha)

Apache-2.0.
