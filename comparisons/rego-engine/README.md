# Rego engine trial (T1)

The gate has to run Rego that users write. The contract path embeds one fixed module compiled to WebAssembly, which would require the OPA toolchain for every policy change. This trial asked whether a Rust interpreter can replace it.

**Decision: embed `regorus` 0.15 with its default features off.** It evaluates Rego source in process, needs no build step, and matched OPA on every recorded case.

## Method and result

`cases.jsonl` holds 25 policy inputs and the results OPA 1.23.0 returned for them. They are every evaluation made by the two-domain spike: the policies in this directory, across accounts payable and deployments.

```console
python comparisons/rego-engine/check.py --opa /path/to/opa
cargo test --locked --test rego_engine
```

The first command checks the record against an OPA binary. The second replays it through the interpreter. On 2 December 2026 both agreed on all 25 cases, using OPA 1.23.0 build `7c0ba9de` on Linux.

## What the trial found beyond the comparison

| Probe in `regorus` | Result |
| --- | --- |
| `10^60 == 10^60 + 1` | **true**: both values are read as the same approximation |
| `2^53 == 2^53 + 1` | false, as it should be |
| `i64::MAX + 1`, and the sum of two values near `i64::MAX` | exact |
| `4.6e18 * 4.6e18` | approximate |

The interpreter is exact within 64 bits and silently approximate beyond. The gate therefore applies the protocol's number rule at its boundary: arguments, facts and observations must be signed 64-bit integers, and anything else is rejected before a policy sees it. A policy that multiplies two large values can still leave the exact range. Running totals are summed in the ledger, not in the policy.

A policy written as `deny` rules fails open when a field is missing, in either engine, because an undefined comparison matches no rule. The gate accepts only the required-checks shape described in the [gate specification](../../spec/gate.md).

The contract path keeps its compiled module unchanged. Its own test shows it preserves a one-unit difference in a conservation check at large magnitudes, which this interpreter would not.
