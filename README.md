# Agentropy

Agentropy checks proposed actions against explicit contracts before execution and verifies the observed result afterwards. The standalone Rust executable embeds compiled Rego, verifies DSSE signatures, and stores permit redemption and mock results in SQLite. The Python SDK talks to that executable using JSON over standard input and output.

## Try the invoice example

```console
cargo build --locked --release
python -m pip install ./python
python examples/invoice_payment.py --binary target/release/agentropy
```

Use `target/release/agentropy.exe` on Windows. The [invoice example](examples/README.md) rejects an inflated payment, authorizes the signed invoice for USD 7,312.50, redeems the permit through a local mock payment rail, and verifies the receipt offline. The deployment consists of the executable and, for Python callers, the SDK. OPA is a build tool for changes to the embedded policy.

## Local interface

| Command | Input and result |
| --- | --- |
| `keygen` | Generate an Ed25519 key pair for a named issuer. |
| `evidence` | Bind signed claims to an exact action and snapshot. |
| `authorize --config PATH` | Evaluate an action and signed evidence. ALLOW issues a single-use permit. |
| `execute --config PATH` | Redeem the permit or recover a prior receipt by lookup. |
| `revoke --config PATH` | Revoke an unused signed permit. |
| `verify` | Check the original action, contract, evidence, permit, and observed receipt against separately configured public keys. |

Each invocation reads one JSON object and returns one JSON object. The trusted executor configuration owns the snapshot, signing keys, audience, database path, and mock outcome. See the [protocol](spec/protocol.md), [contract schema](spec/contract.schema.json), and [trust model](spec/threat-model.md) for the data and trust boundaries.

## Verify the workspace

```console
cargo test --locked
pwsh -NoProfile -File scripts/check-preregistration.ps1
```

The [permit model](model/README.md) and [normative vectors](vectors/PROVENANCE.md) provide independent protocol checks. The [G2 comparison](comparisons/G2_DECISION.md) records why policies use Rego. Agentropy uses the [Apache-2.0 license](LICENSE).
