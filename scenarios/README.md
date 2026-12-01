# Agentropy G2 preregistration

The twelve fixtures in [scenarios.json](scenarios.json) define the expected behavior before any comparator runs. Each fixture identifies an action, evidence, trusted state, expected result, and the requirements that produce it. The fixtures use synthetic actions and trusted observations throughout.

## Decision rule

Build the kernel if at least four scenarios are classified as **cannot express** in each of the Microsoft Agent Governance Toolkit, Cedar, and OPA, and all four share a registered mechanism. Otherwise extend the closest tool and reduce P04 through P06 to the extension. Treat an invalid or incomplete comparison as a blocker to the decision.

S01, S02, and S08 are fairness controls. All three controls must be classified as native in each tool. Investigate and correct the comparison setup if a control fails, then rerun it before applying the decision rule. Mechanism labels in the fixtures are fixed before classification. Several scenarios exercise more than one mechanism.

## Comparison procedure

Run each baseline and every listed variant in a fresh fixture context. A variant replaces values at the given slash-separated paths, with zero-based indices for arrays. Paths are relative to the baseline fixture. A slash before a field name selects that field. The result and any listed counters or receipt IDs must match the expected values. Observe lifecycle counters from the mock store and effect adapter.

Keep the authority for each input unchanged. Supply action facts from the proposal, state from the trusted fixture, and envelope data and keys from their specified sources. An evidence envelope's `payload_utf8` contains the exact signed bytes after UTF-8 encoding. Decode `signature_base64` and the issuer's `public_key_base64` as standard base64. Trust roots are configured separately from the envelope. These fixtures exercise signature verification and select no production envelope format.

A harness may load fixtures, send inputs through the documented tool interface, normalize the reported verdict, simulate failures at specified effect boundaries, and observe results. If the harness implements a required check or state transition, count that behavior as custom code. Keep benchmarks and production integration decisions separate from the G2 verdict check.

| Classification | Criterion |
| --- | --- |
| Native | A supported policy language, built-in capability, or documented configuration expresses and enforces every listed requirement. All baseline and variant expectations pass using the tool's authoritative decision or lifecycle interface. |
| Needs custom code | A documented integration or extension supplies a required check or transition. The comparator remains on the authoritative path and the runnable integration passes the baseline and variants under the same trust assumptions. |
| Cannot express | The comparator cannot enforce at least one required behavior through its supported policy, lifecycle, or integration interfaces without replacing its authoritative role or changing the trust assumptions. Record the missing behavior and the documented interface or reproducible limitation that establishes it. |

For each cell, retain the exact tool version, input fixture, reproduction command, observed results, and a brief classification rationale. Unsupported environments and unrun cases leave the cell unclassified. Use the combined baseline and variant evidence to compare the available extension paths in the decision memo.
