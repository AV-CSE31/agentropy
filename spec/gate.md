# Agentropy action gate

The gate checks an agent's proposed call against an operator-owned binding. The binding chooses the fact sources, Rego policy, business key, quota, effect, and observer.

## Configure a binding

The gate config contains a database path, receipt signer, and bindings. Each binding names a tool and a Rego policy file. Relative paths to the policy file and database resolve from the configuration directory. Command arrays are trusted argument vectors.

1. A call is {tool, `principal`, args}. The gate canonicalizes args using the [protocol's JSON rules](protocol.md). Numeric arguments are signed 64-bit integers. The service authenticates the caller and supplies principal. The local CLI trusts its caller.
2. The business key is a canonical JSON array of string or integer values from the configured argument paths. A path is a list of object names and array indices.
3. A binding can select `key_lifecycle` with mode `once_ever` (default), `once_per_window` with positive seconds, or retry_failed. A window starts at claim time and opens at the exact expiry boundary for settled attempts. Retry mode reopens `REJECTED` and `VIOLATED` attempts. `PENDING` and `UNKNOWN` always retain their reservation.
4. An active reservation for different arguments yields `KEY_CONFLICT`. The service and MCP proxy also return a conflict if the attempt belongs to a different principal. An exact replay returns the result of that attempt or recovers by authoritative lookup without dispatch. `VERIFIED` describes the observation in its receipt. To verify that a repeatable action still holds after an intervening change, use an appropriate window or encode the desired-state generation into the key.
5. Every authorized attempt has an execution_key. The first attempt preserves the legacy key as its dispatch identity. Subsequent attempts receive a fresh key. Effects and observers must use `execution_key` for dispatch idempotency and lookup. The stable business key remains in key. A violation may follow a committed effect. Enable `retry_failed` only for bindings that can safely reconcile or repeat that effect.

## Evaluate and reserve

6. Fact sources receive `{tool, principal, args, key}`. They must be read-only with respect to external state. The SQLite demonstration uses a rolled-back transaction to measure proposed changes. An unavailable fact is omitted and reported. Every required check must still be proven.
7. A quota selects the scope and optional non-negative amount through argument paths. An omitted amount counts as one. The gate counts claimed attempts, including unresolved and violated outcomes. Rejected and released attempts leave the running total. The optional quota window is independent of the key lifecycle window.
8. The `data.gate.pre` rule sees {tool, `principal`, args, facts, unavailable, ledger, now} plus `approval.by` for an authenticated grant. It must produce required, passed and hold check lists. Every required check must be proven. An empty or malformed result fails closed. Policy entry points and builtin references are validated at load.
9. An outstanding hold creates a random challenge valid for 15 minutes. The challenge identifies one exact tool, business key, canonical argument object and authenticated principal. A separately authenticated approver inspects the held request through the operator review entry point and signs that challenge with a configured Ed25519 key. The requester cannot approve their own hold. The gate reevaluates current facts and policy on the next call and consumes the grant at claim. Legacy unsigned holds must be submitted again.
10. Claim is a SQLite write transaction. It compares the active attempt, the quota totals, and the approval with the values used during preflight. If contention changes any of these, the gate checks again. The durable decision and reservation commit together. Only the invocation that creates the reservation receives the intent.
11. Advisory preflight checks policy and logs a decision without taking a reservation. Claude Code maps decisions to its host permission behavior. The agent can act with whatever credentials it still holds.
12. Shadow mode, enabled by top-level `shadow: true`, reads facts and evaluates preflight without reserving, issuing approvals, forwarding effects or running confirmation. It records the decision that would apply against the current ledger. Shadows leave quota balances as they were. A decision log is paged by monotonically increasing record ID and includes policy checks and argument digests. Business keys can contain sensitive identifiers.

## Dispatch and confirm

13. The gate may run the trusted local effect or return the normalized request and a private, unguessable intent to a trusted execution adapter. The adapter, rather than the agent, must receive the intent and report the result for enforcement. A split call that crashes after reservation is recoverable through lookup. A split call abandoned before dispatch stays `UNKNOWN` unless the operator establishes that no effect occurred.
14. The configured observer reads the original attempt's request. The `data.gate.post` rule receives that request plus observed and the original trusted now sample. Failed observation or policy evaluation leaves the attempt UNKNOWN.
15. Explicit `no_effect` from a trusted executor settles `REJECTED` and frees its quota. A trusted command can emit `{"outcome":"no_effect"}` and exit successfully after it has established that nothing committed. A transport error, tool error, or timeout is ambiguous and requires observation. Legacy successful commands can continue to emit no output.
16. An observation satisfying every postcondition yields VERIFIED. An unmet postcondition after reported success yields VIOLATED. An unmet postcondition following an ambiguous dispatch or recovery remains UNKNOWN. Settlement is tied to the attempt and the first terminal result wins. An operator may release `UNKNOWN` only after ruling out a committed effect and ensuring there is no running executor.
17. `VERIFIED` and `VIOLATED` carry a signed DSSE action receipt. It contains the business and execution keys, the original decision and fact digests, the observation, and the postcondition checks. The receipt verifier authenticates it and binds it to the tool and exact arguments.

## Trust boundaries

The operator owns the policy, clock, gate database, trusted worker commands, receipt signer, approval public keys, service identity map, and upstream credentials. A change between preflight and execution can invalidate a fact. Enforce critical preconditions again at the effect boundary. The SQL example checks the live transaction and commits its idempotency record with the change.

The loopback service receives caller tokens and keeps the gate config off the agent's filesystem. Run it as a separate OS identity with protected config, commands, database and upstream credentials. The MCP proxy is an enforcement point when it exclusively holds access to the upstream. See the [adapter configuration](../python/README.md) for deployment details.

## Test a binding with fixture facts

Send a JSON fixture document to `agentropy gate-test --config PATH` on stdin. Use the same fields that your policy reads at preflight or confirmation.

```json
{
  "tool": "run_sql",
  "cases": [
    {
      "name": "missing dry run",
      "rule": "pre",
      "input": {"args": {"expected_rows": 1}, "facts": {}},
      "expected": "DENIED"
    }
  ]
}
```

Use `ALLOWED`, `DENIED`, or `HELD` for preflight and `VERIFIED` or `VIOLATED` for confirmation. The command runs the policy alone. A fixture mismatch exits with status 2 and reports the expected and actual verdicts. Supported offline built-ins include regex, glob, time, encodings, SHA-256, and SHA-512. Supply `input.now` in seconds for fixtures that use `time.now_ns()`.

## Upgrade an M1 ledger

Stop M1 workers before upgrading. The gate migrates execution rows transactionally and preserves old reservations, quota history, and receipts. Submit any still-needed holds again to get a signed approval challenge.
