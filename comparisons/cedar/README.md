# Cedar

Tested the official `@cedar-policy/cedar-wasm` 4.15.0 on Node 24.14.0. The lockfile records the package and its integrity hash. The harness uses Node's built-in crypto and SQLite APIs. Run from the repository root.

```console
npm ci --prefix comparisons/cedar
npm test --prefix comparisons/cedar
```

All 25 baseline and variant cases passed. The runner prints every verdict and observes the lifecycle counters from the SQLite host. [Cedar authorization documentation](https://docs.cedarpolicy.com/auth/authorization.html)

| Scenarios | Classification | Tested mechanism |
| --- | --- | --- |
| S01, S02, S08, S12 | Native | Cedar checks numeric bounds, set membership, role relationships, and committed manifest scope. |
| S03, S04, S07, S09 | Needs custom code | The host authenticates each signed fact. Cedar checks action binding, freshness, and receipt postconditions. |
| S05, S06 | Needs custom code | The host aggregates records and computes totals with `BigInt` where fixture amounts exceed Cedar's integer range. Cedar compares the results. |
| S10, S11 | Needs custom code | The host implements durable permit state, dispatch intent and receipt lookup. Cedar gates admission, redemption and recovery with configured policy. |
