# Agentropy

Agentropy checks an agent's proposed action against a Rego policy, reserves the operation in SQLite, and verifies the result against an authoritative observation. Each tool has a binding for its facts, key lifecycle, policy, quota, and confirmation.

## Try the SQL change guard

```console
cargo build --locked --release
python -m pip install ./python
python examples/sql_guard/demo.py --binary target/release/agentropy
```

Use `target/release/agentropy.exe` on Windows. An MSVC build requires the Spectre-mitigated C++ libraries for the target architecture. The [SQL example](examples/sql_guard/README.md) runs offline on a disposable SQLite database. It measures affected rows and tables in a rolled-back transaction, holds a 400-row update for signed DBA approval, and commits a debit and its idempotency record in the same transaction.

The [other examples](examples/README.md) exercise synthetic payments and deployments through the same gate. The invoice example also demonstrates the older [signed permit protocol](spec/protocol.md).

## Connect an agent

- The MCP proxy evaluates and reserves a call, forwards the normalized arguments to a configured upstream, and confirms the effect. Enforce at the proxy by giving it exclusive access to the upstream.
- The Claude Code `PreToolUse` hook is advisory. It can deny or ask through Claude Code. Existing agent credentials remain usable outside the hook.
- The loopback service authenticates callers and approvers and runs under an operator identity. Approvers sign a challenge after reviewing the exact held request.
- Shadow mode evaluates preflight and writes decisions without dispatching effects or reserving quota. Enable it with top-level `shadow: true`.

See the [adapter and service setup](python/README.md) and the [gate specification](spec/gate.md).

## Local interface

The CLI reads one JSON object on stdin and writes one JSON object on stdout. The Python SDK wraps the same interface.

| Command | Purpose |
| --- | --- |
| gate | Evaluate, reserve, run the configured local effect, and confirm. |
| `gate-check`, `gate-confirm` | Split preflight from observation for a trusted executor. |
| `gate-review`, `gate-sign-approval`, `gate-approve` | Review a held request, sign its challenge, and submit the signed grant. |
| `gate-decision-log` | Page through recorded preflight decisions, including refusals and shadow results. |
| `gate-validate`, `gate-test` | Load and validate configuration, or evaluate a binding on fixture facts without running hooks. |
| `gate-release`, `gate-verify` | Release an operator-reconciled UNKNOWN attempt or verify a signed receipt. |
| `keygen`, `evidence`, `authorize`, `execute`, `revoke`, `verify` | Generate keys or use the signed permit protocol. |

Commands that load bindings take `--config PATH`. Leave the configuration and any credentials with the trusted executor. See the [gate specification](spec/gate.md) for lifecycle and retry semantics.

## Verify the workspace

```console
cargo test --locked
python tests/gate_process_acceptance.py target/debug/agentropy
python scripts/check_vectors.py
pwsh -NoProfile -File scripts/check-preregistration.ps1
```

The process check verified one effect across 16 simultaneous calls for one key and exactly five effects across 16 different keys under a quota of five. It recovered a committed effect after killing the gate mid-effect. Use the `.exe` suffix on Windows.

The [permit model](model/README.md) and [normative vectors](vectors/PROVENANCE.md) provide independent protocol checks. The [G2 decision](comparisons/G2_DECISION.md) and [Rego engine trial](comparisons/rego-engine/README.md) document the policy engine choices. Agentropy uses the [Apache-2.0 license](LICENSE).
