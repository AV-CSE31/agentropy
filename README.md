# Agentropy

Agentropy checks an agent's proposed action before it runs and checks the result afterwards. It is alpha software with two parts:

- **The action gate** takes a tool call, fetches the facts itself, decides with a Rego policy you write, runs the call once and confirms the result. One configuration entry binds it to a tool. This is the part to build on.
- **The permit protocol** issues a signed single-use permit for an exact action and redeems it at most once, with revocation and crash recovery. It is modelled in TLA+ and its only executor is a mock.

The Python SDK talks to the Rust executable using JSON over standard input and output.

## Try the action gate

```console
cargo build --locked --release
python -m pip install ./python
python examples/gate/run.py --binary target/release/agentropy
```

Use `target/release/agentropy.exe` on Windows. The [gate example](examples/README.md#action-gate) runs one gate against two unrelated domains, accounts payable and deployments. Each fact, effect and confirmation is a separate process, as a real integration would be. It refuses an inflated amount, a repeated payment, a self-approved change and a third payment that passes the daily budget. It holds a large payment until someone else approves it, and reports a settlement that came back one unit short.

A binding answers five questions for one tool:

| Question | Configuration | Example |
| --- | --- | --- |
| Which facts must be looked up? | `facts` | The invoice as the ERP holds it |
| What must be true? | `policy` | Rego: every name in `required` must be proven |
| What may happen only once? | `key` | The invoice ID |
| What counts toward a running total? | `quota` | The amount, per day |
| How is it done and confirmed? | `effect`, `confirm` | Pay, then read the settlement back |

See the [gate specification](spec/gate.md) for the rules and limits, and the [gate plan](AGENTROPY_GATE_PLAN.md) for what is and is not built.

### What the gate does not do yet

- **It does not authenticate the caller.** `principal` is taken as given. Checks that compare people, such as "the requester is not the approver", are only as good as whatever sits in front of the gate.
- **It is a command, not a service.** The configuration file holds the receipt signing key, so whoever can run the gate can read that key. Run it only as a trusted operator until service mode exists.
- **Facts and effects are local commands.** There is no HTTP or MCP source yet. A command can wrap either.
- **It cannot stop an agent that holds the real credentials.** The gate enforces only what must pass through it.
- **Numbers are 64-bit integers.** Decimals and larger integers are rejected, so use minor units.

## Try the permit example

```console
cargo build --locked --release
python -m pip install ./python
python examples/invoice_payment.py --binary target/release/agentropy
```

The [invoice example](examples/README.md) rejects an inflated payment, authorizes the signed invoice for USD 7,312.50, redeems the permit through a local mock payment rail, and verifies the receipt offline. OPA is a build tool for changes to the embedded contract policy.

This path is a demonstration of the permit protocol and no more. [`tests/permit_path_gaps.rs`](tests/permit_path_gaps.rs) records what it does not do:

- The executable's only rail is a mock that returns one fixed outcome. Any invoice other than the fixture's is paid and then reported as VIOLATED.
- A permit is single-use, but nothing ties an invoice to one permit. The same invoice under a new action ID is paid again, and the budget in the snapshot never falls.
- Contracts have five operators and no negation.
- The caller passes a configuration file that contains the authority's private key, and the example holds every key in one process.

## Local interface

| Command | Input and result |
| --- | --- |
| `keygen` | Generate an Ed25519 key pair for a named issuer. |
| `evidence` | Bind signed claims to an exact action and snapshot. |
| `authorize --config PATH` | Evaluate an action and signed evidence. ALLOW issues a single-use permit. |
| `execute --config PATH` | Redeem the permit or recover a prior receipt by lookup. |
| `revoke --config PATH` | Revoke an unused signed permit. |
| `verify` | Check the original action, contract, evidence, permit, and observed receipt against separately configured public keys. |
| `gate --config PATH` | Check a tool call against its binding. If every required check is proven, run it once and confirm it. |
| `gate-approve --config PATH` | Approve the request held for a key. |
| `gate-release --config PATH` | Free a key stuck in UNKNOWN once an operator knows its effect did not happen. |
| `gate-verify` | Authenticate an action receipt against configured public keys and the original arguments. |

Each invocation reads one JSON object and returns one JSON object. The trusted executor configuration owns the snapshot, signing keys, audience, database path, and mock outcome. See the [protocol](spec/protocol.md), [contract schema](spec/contract.schema.json), and [trust model](spec/threat-model.md) for the permit path's data and trust boundaries.

## Verify the workspace

```console
cargo test --locked
pwsh -NoProfile -File scripts/check-preregistration.ps1
```

The [permit model](model/README.md) and [normative vectors](vectors/PROVENANCE.md) provide independent protocol checks, and CI runs the model with its three mutations. The [G2 comparison](comparisons/G2_DECISION.md) records why policies use Rego, and the [engine trial](comparisons/rego-engine/README.md) records why the gate evaluates them with an embedded interpreter. Agentropy uses the [Apache-2.0 license](LICENSE).
