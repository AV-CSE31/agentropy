# Microsoft Agent Governance Toolkit

Tested `agent-governance-toolkit-core` 5.0.0 with CPython 3.12.6 and `cryptography` 49.0.0. The harness requires no service or model. From the repository root in an isolated Python environment, run the following.

```console
python -m pip install agent-governance-toolkit-core==5.0.0 cryptography==49.0.0
python comparisons/microsoft/run.py
```

All 25 baseline and variant cases passed. The harness emits the observed verdict and counters for each case. Agent OS `PolicyEngine.check_violation` determines whether its configured conditions allow the proposed action, outcome check, redemption, or lookup. [Toolkit policy schema](https://github.com/microsoft/agent-governance-toolkit/blob/main/agent-governance-python/agent-os/docs/policy-schema.md)

| Scenarios | Classification | Tested mechanism |
| --- | --- | --- |
| S01, S02, S08 | Native | Agent OS conditions evaluate numeric bounds, payee membership, and trusted roles. |
| S03, S04, S07, S09 | Needs custom code | The host authenticates Ed25519 fixture bytes under explicitly configured keys and submits the signed attributes for policy checks. The host maps stale evidence to HOLD and distinguishes outcome verdicts from authorization. |
| S05, S06 | Needs custom code | The host selects and deduplicates ledger records and computes exact totals. Agent OS compares the results. |
| S10, S11 | Needs custom code | The host maintains approval revocation and durable dispatch intent, runs the synthetic effect, and recovers observed receipts by lookup. Agent OS gates authorization, redemption, and lookup. |
| S12 | Needs custom code | The host expands the trusted candidate manifest into the full set of policy checks, including committed changes absent from the worktree. |
