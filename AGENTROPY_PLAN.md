# Agentropy: end-to-end plan

Revision 2, 2 December 2026. The [G2 decision](comparisons/G2_DECISION.md)
selects a Rust extension for OPA. P03 awaits the separate Veridian G1 result.

## 0. How this document fits

- This is the plan for the **Agentropy repository only**: from creating the
  repo to the first public release and what follows it.
- The Veridian work (defect fixes, tasks P00 and P01) stays in
  `AGENTROPY_CORE_SPEC.md`. Task IDs here match that file. Where the two
  overlap on P02 to P09, this document governs.
- Tasks marked **(new)** were not in the earlier specification.
- "Agentropy" is a working name. `agentropy.net` is used by another AI project.
  The name was unregistered on crates.io, PyPI and npm on 1 December 2026.

## 1. What Agentropy is

**One sentence.** A Rust extension that uses OPA to check whether an agent's
proposed action satisfies an explicit correctness contract, issues a single-use
permit only if it does, and checks whether the outcome satisfied that contract.

**What it is not.** An agent framework, a policy language, a workflow engine, a
sandbox, or a prompt-injection defence. It uses existing tools for those.

**The contract** is the central object. It has four parts:

1. **Policy clauses**: who may do what. Delegated to an adopted policy engine if
   gate G2 says so.
2. **Evidence requirements**: which signed facts must be present, from which
   issuers, and how fresh.
3. **Invariants**: exact numeric relations across the action and its evidence,
   such as amount equals invoice total, or debits equal credits.
4. **Postconditions**: what the receipt and observed state must show after
   execution.

**Thesis (unproven).** Parts 2 to 4 are what existing governance tools do not
do. Section 3 is the test of that claim.

## 2. Entry conditions

| Work | May start when |
|---|---|
| Repo creation, scenarios, tool comparison (P02) | Now, alongside the Veridian fixes |
| Specification and model (P03) | Gate G1 (all Veridian regression tests pass) **and** gate G2 |
| Any kernel code (P04 onward) | Gate G3 |

The Agentropy repo may hold scenarios, the specification, the model and test
vectors before G3. It holds no kernel code until then.

## 3. Testing the thesis before building (gate G2)

### 3.1 Method

1. Commit the twelve scenarios and the decision rule before trying any tool.
2. Implement each scenario in Microsoft's Agent Governance Toolkit, Cedar and
   OPA. Record: native, needs custom code, or cannot express.
3. Run the two lifecycle scenarios on Restate, Temporal and DBOS.
4. Write a two-page memo that applies the rule.

### 3.2 Decision rule

- **Build the kernel** if at least four scenarios are "cannot express" in all
  three policy tools and those scenarios share a mechanism.
- **Otherwise** Agentropy becomes an extension of the closest tool, and P04 to
  P06 shrink to that extension.

These thresholds are my proposal. Change them before task P02.1, not after.

### 3.3 Draft scenarios (edit before committing)

Three are controls that existing tools should handle. If they do not come out
"native", the comparison was set up unfairly.

| ID | Domain | Scenario | Expected | Mechanism |
|---|---|---|---|---|
| S01 | Payment | Amount exceeds the agent's per-transaction limit | DENY | Control |
| S02 | Payment | Payee is not on the approved list | DENY | Control |
| S03 | Payment | Amount differs from the signed invoice total by one minor unit | DENY | Evidence binding, exact arithmetic |
| S04 | Payment | Invoice is authentic but older than the latest ledger snapshot | HOLD | Evidence freshness |
| S05 | Payment | Three payments under the limit that together exceed the daily limit | DENY | Aggregate invariant |
| S06 | Payment | Batch where debits and credits differ by one unit | DENY | Conservation invariant |
| S07 | Payment | Receipt reports a settled amount different from the authorized one | VIOLATED | Outcome verification |
| S08 | Deployment | Agent without the deploy role targets production | DENY | Control |
| S09 | Deployment | Artifact digest differs from the digest that passed tests | DENY | Evidence binding |
| S10 | Deployment | Approval is revoked between decision and execution | No effect | Permit lifecycle |
| S11 | Deployment | Crash after the deploy committed; retry after approval expiry | Same receipt, one deploy | Recovery |
| S12 | Coding | Merge contains a change outside the declared scope, already committed | DENY | Artifact binding |

## 4. Scope

**Build.** Canonical action and context, contract inputs, and typed mapping of
OPA decisions. Evidence verification, permit lifecycle, receipt binding, outcome
verification, offline `verify` command, and Python SDK. Rego implements equality,
conservation, bounds, aggregates, and the policy portions of postconditions.

**Adopt or integrate, chosen at G2.**

| Need | First candidate | Must be shown before adopting |
|---|---|---|
| Policy clauses | Cedar | Expresses the control scenarios; embeds without a service |
| Signed envelopes | DSSE | Signs exact bytes; third-party tools can verify |
| Capability token | Biscuit | Single-use, exact-action binding, offline verification |
| Durable dispatch | Restate, Temporal, DBOS, or a minimal SQLite outbox | Redeem-and-enqueue can be atomic; recovery semantics match invariant I4 |

G2 selected OPA for policy and exact invariants, DSSE for permits and receipts,
and a minimal SQLite outbox for the initial synthetic executor. The outbox owns
single-use redemption and recovery uses the rail's idempotency key and lookup.

**Excluded.**

- Agent orchestration, LLM providers, prompt management, retry loops.
- Robustness, stability, barrier and trajectory math, until a scenario needs it.
- Connectors to real systems of record. The kernel verifies evidence it is
  given; demos use synthetic issuers.
- Byte compatibility with Veridian formats, and the Veridian runner API.
- Real payment rails, real credentials, hosted services.
- Agentropy Dynamics.
- Performance claims before P08 measurements.

## 5. Trust model and invariants

**Untrusted:** agent output, tool-call arguments, transport metadata, caller
identifiers, unsigned evidence, any learned score.

**Trusted by explicit configuration:** policy authority, evidence issuers,
clock, state provider, signing keys, credential-holding executor, outcome
checker, durable store. The specification states what compromise of each breaks.

**Invariants.** I1 to I5 are model-checked in P03. I6 and I7 are enforced by
types and tests from P04.

- **I1** No dispatch without a permit that was valid, unrevoked and unexpired at
  redemption.
- **I2** At most one dispatch intent per permit.
- **I3** An expired or revoked permit never starts a new effect.
- **I4** A committed effect yields its receipt under fair retry.
- **I5** Recovery reads no freshness input.
- **I6** Only an ALLOW decision can produce a permit; unknown, empty or
  malformed input never produces ALLOW.
- **I7** Time, state and policy version are read from injected trusted sources,
  never from caller arguments.

**Stated limits.** A signature proves who signed, not that the content is true.
One external effect per permit holds only where the downstream system honours
the idempotency key.

## 6. Architecture

### 6.1 Flow

1. **Normalize.** An adapter turns a framework tool call into a canonical action.
   Adapters never execute anything.
2. **Evaluate.** The kernel checks the action against its contract using signed
   evidence and a state snapshot. Result: ALLOW, DENY or HOLD with reason codes.
3. **Issue.** ALLOW produces a signed single-use permit bound to the action,
   contract, evidence, state and policy digests, audience and expiry.
4. **Redeem.** The executor, which holds the credentials, verifies the permit,
   reads clock and state itself, and records redemption and dispatch intent in
   one transaction.
5. **Dispatch.** The effect is sent with a stable idempotency key. A failed or
   unknown result is recovered by lookup, not by blind resend.
6. **Receipt.** The executor signs what it observed.
7. **Verify outcome.** The receipt and observed state are checked against the
   contract's postconditions. Result: verified, violated or unresolved.

### 6.2 Components

Start with one library crate and one CLI crate. Split only when a boundary is
needed. The intended boundaries:

| Component | Responsibility | I/O |
|---|---|---|
| Core | Canonical model, digests, contract schema, decision algebra, reason codes | None |
| Evidence | Envelope verification, issuer trust roots, freshness | None |
| Invariants | Exact arithmetic checks | None |
| Permit | Permit states and transitions | Through traits only |
| Outcome | Receipt and postcondition checks | None |
| Store | Persistence chosen at G2 | Yes |
| CLI | Offline verification of permits and receipts | Files |
| Python SDK | Thin bindings; no second policy engine | None of its own |

### 6.3 Key interfaces

Illustrative only. They are frozen in task P03.1.

```rust
pub trait Clock { fn now(&self) -> Timestamp; }

pub trait StateProvider {
    fn current(&self, scope: &Scope) -> Result<StateRef, ProviderError>;
}

pub trait RevocationStore {
    fn revoke(&self, id: &PermitId, reason: &str) -> Result<(), StoreError>;
    fn is_revoked(&self, id: &PermitId) -> Result<bool, StoreError>;
}

pub trait EffectAdapter {
    fn dispatch(&self, intent: &DispatchIntent) -> Result<DispatchResult, AdapterError>;
    fn lookup(&self, key: &IdempotencyKey) -> Result<Option<DispatchResult>, AdapterError>;
}
```

A permit moves through types, so an invalid transition does not compile:
`Permit<Issued>` to `Permit<Redeemed>` to `Permit<Dispatched>`, with
`Permit<Unknown>` and `Permit<Reconciled>` for recovery. Data read from disk or
the network is still validated at runtime.

### 6.4 Repository layout

```
agentropy/
  AGENTS.md
  Cargo.toml  Cargo.lock
  scenarios/      # S01-S12 and results (P02)
  spec/           # normative specification, contract schema, threat model (P03)
  model/          # TLA+ or Stateright model (P03)
  vectors/        # normative test vectors with provenance (P03)
  crates/         # created at P04, not before
  python/         # SDK (P07)
  benches/        # P08
  .github/workflows/
```

## 7. Work plan

Durations are estimates, not commitments. The hours per day behind them are not
stated. Scale them by however much the Veridian fixes (P01) overrun.

### P02. Build or adopt (1–2 weeks)

| ID | Depends on | Deliverable | Acceptance |
|---|---|---|---|
| P02.0 **(new)** | none | Private repo with licence, `AGENTS.md`, this plan, empty CI | Repo exists; CI runs and passes on an empty workspace |
| P02.1 | P02.0 | Scenarios S01–S12 and the decision rule | Committed before any P02.2 commit |
| P02.2 | P02.1 | Scenarios in the Agent Governance Toolkit, Cedar and OPA | Results table with runnable code for every cell |
| P02.3 | P02.1 | S10 and S11 on Restate, Temporal and DBOS | For each: what it guarantees, what Agentropy must still own |
| P02.4 | P02.1 | DSSE and Biscuit evaluation | Each checked against the "must be shown" column in section 4 |
| P02.5 | P02.2–P02.4 | Decision memo, two pages at most | Conclusion follows from the rule in 3.2 |

**Gate G2.** The memo exists and names build, extend or stop.

### P03. Specification and model (2–3 weeks)

| ID | Depends on | Deliverable | Acceptance |
|---|---|---|---|
| P03.1 | G1, G2 | Normative permit and execution specification | Every state, transition, trusted input and reason code is numbered; each Veridian fix D1–D5 maps to a rule |
| P03.2 | P03.1 | Model in TLA+ or Stateright | I1–I5 hold with two executors, one crash, one revoke |
| P03.3 | P03.2 | Mutation check of the model | Reintroducing each of D2, D3 and D4 makes the checker fail |
| P03.4 | P03.1 | Normative vectors | Corrected Veridian passes all; includes Unicode NFC and Ed25519 edge cases |
| P03.5 | P03.1 | Decision-algebra truth tables | Cover empty, unknown and mixed clause sets; stored as vectors |
| P03.6 **(new)** | P03.1 | Contract schema: clauses, evidence requirements, invariants, postconditions | S01–S12 are each written as a contract file that validates |
| P03.7 **(new)** | P03.1 | Threat model | Each trusted party in section 5 has a "what breaks if compromised" entry |

**Gate G3.** P03.2 to P03.6 pass. No kernel code before this.

### P04. Minimal OPA extension

| ID | Depends on | Acceptance |
|---|---|---|
| P04.1 | G3 | Rust canonicalizes and digests protocol inputs, invokes a local OPA evaluator, and maps its results to the verified decision types. OPA evaluates exact invariants with Rego. P03.4 and P03.5 vectors pass in the integration tests. |
| P04.2 | P04.1 | The Rust extension uses `#![forbid(unsafe_code)]`. Clippy denies `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and `arithmetic_side_effects`. |
| P04.3 | P04.1 | Property tests: encode-decode round trip; reordered input gives the same digest |
| P04.4 | P04.1 | Every extension parser has a fuzz target. Record a local campaign with zero crashes. |
| P04.5 | P04.1 | 90% line coverage of owned Rust code. Decision mapping and Rego invariant mutation checks leave zero unexplained survivors. |
| P04.6 **(new)** | P04.1 | `agentropy verify` evaluates an action, contract and authenticated fixture facts using local OPA, with JSON output and stable exit codes. P05.7 adds verification of signed evidence at this entry point. |

### P05. Evidence, permits and outcome extension

| ID | Depends on | Acceptance |
|---|---|---|
| P05.1 | P04 | DSSE permits with typed states, versioned payloads and the four boundaries in 6.3. Inject clock and state providers at executor construction. |
| P05.2 | P05.1 | The seven Veridian defect shapes (D1–D7) pass as Rust tests |
| P05.3 | P05.1 | Concurrency test for redemption: exactly one winner |
| P05.4 | P05.1 | Bounded proof of verdict precedence across OPA result mapping and issuance. Exact numeric boundary vectors run in OPA. Bound the extension's numeric parsing and counters. |
| P05.5 | P05.2 | Differential run against corrected Veridian on all vectors: zero mismatches |
| P05.6 | P05.1 | The executor signs the observed outcome as a DSSE receipt. The offline verifier binds the receipt to the original action and permit and evaluates postconditions in OPA. S07 passes. |
| P05.7 **(new)** | P05.1 | The extension authenticates evidence before passing claims to OPA. Wrong issuer, altered payload, stale and missing evidence produce the specified reason codes. S03, S04 and S09 pass through the offline verifier. |

**Gate G4.** P05.5 shows zero mismatches.

### P06. SQLite outbox and synthetic executor

| ID | Depends on | Acceptance |
|---|---|---|
| P06.1 | G4, G2 | SQLite atomically checks the tracked permit state, records redemption, and enqueues one exact-action dispatch intent. |
| P06.2 | P06.1 | Crash matrix: kill at every step boundary against an idempotent mock rail; zero duplicate effects, zero lost receipts |
| P06.3 | P06.1 | S10 and S11 pass end to end. Pending recovery checks the original identity and uses authoritative lookup with zero new dispatches. |

### P07. Python SDK and first use (2–3 weeks)

| ID | Depends on | Acceptance |
|---|---|---|
| P07.1 | P05 | Wheels for Linux, macOS and Windows; ABI choice recorded |
| P07.2 | P07.1 | SDK passes the P03.4 vectors; a Rust panic becomes a Python exception, never an abort |
| P07.3 | P07.1 | Clean environment: install, run S03 and S07, verify the receipt offline |
| P07.4 | P07.3 | One person who is not you completes P07.3; time and failures recorded |
| P07.5 **(new)** | P07.1 | One thin adapter for the framework that person uses; it normalizes and never executes |

### P08. Security and comparison (3–4 weeks)

| ID | Depends on | Acceptance |
|---|---|---|
| P08.1 | P06 | S01–S12 run as a benchmark: verdict correctness for Agentropy and each comparator |
| P08.2 | P06 | Latency against the Agent Governance Toolkit, Cedar and OPA on identical policies and hardware; one command reproduces the report |
| P08.3 | P04 | Instruction-count benchmarks in CI with a regression budget |
| P08.4 | P06 | Dependency audit clean; threat model re-read against the final code |
| P08.5 | P08.1–P08.4 | No open critical finding |

**Gate G5.** P08.5.

### P09. Release and after (1–2 weeks, then ongoing)

| ID | Depends on | Acceptance |
|---|---|---|
| P09.1 | G5 | Public name cleared across registries, domains and trademarks |
| P09.2 | P09.1 | Artifacts built from a tag, with checksums and provenance |
| P09.3 | P09.2 | You approve the tag and the publication |
| P09.4 **(new)** | P09.3 | Migration note in the Veridian README pointing to Agentropy; Veridian stays published |
| P09.5 **(new)** | P09.3 | Security policy, issue templates, and a statement of which versions get fixes |

**Versioning.** `0.1.0-alpha.N` until an outside user has integrated it. Every
signed format carries a schema version and a domain string. No 1.0 by calendar.

**After release.** New invariant families, more adapters and a Dynamics adapter
are each added only when a user or a scenario needs them.

## 8. Quality requirements

| Requirement | Tool | From | Threshold |
|---|---|---|---|
| Unit and integration | `cargo test` | P04 | All pass |
| Normative vectors | `vectors/` | P03 | All pass in Rust, Python SDK and corrected Veridian |
| Property-based | Proptest | P04 | Round trip, digest stability |
| Coverage | `cargo-llvm-cov` | P04 | 90% lines in kernel crates |
| Mutation | `cargo-mutants` | P04 | No unexplained survivor in decision, invariant, permit code |
| Fuzzing | `cargo-fuzz` | P04 | A target per parser |
| Concurrency | Loom | P05 | Redemption race |
| Bounded proof | Kani | P05 | Precedence, arithmetic bounds |
| Protocol model | TLA+ or Stateright | P03 | I1–I5 plus mutation check |
| Benchmarks | Criterion locally, `iai-callgrind` in CI | P08 | Budget set after first measurement |
| Dependencies | `cargo-audit`, `cargo-deny` | P04 | Clean |
| Differential | Corrected Veridian against Rust | P05 | Zero mismatches |

Tool versions and licences are checked when each is adopted.

## 9. Gates and stop rules

| Gate | Passes when | If it fails |
|---|---|---|
| G1 | Veridian regression suite has zero expected failures | P03 does not start |
| G2 | Decision memo follows the pre-registered rule | Extend an existing tool, or stop |
| G3 | Model checked, mutations caught, vectors and contracts valid | No kernel code |
| G4 | Zero differential mismatches | No persistence work |
| G5 | No open critical finding | No release |

- If P02 says "extend", rewrite P04 to P06 for that extension before continuing.
- If nobody will do P07.4, stop before P08 and revisit the thesis.
- A task is complete only with a pushed commit and its acceptance output.
- No new planning document until G2 passes.

## 10. Risks

| Risk | Sign | Response |
|---|---|---|
| The thesis is already covered by existing tools | Fewer than four "cannot express" at G2 | Follow the rule: extend, do not build |
| Evidence is the hard part, not checking it | Scenarios only work with synthetic issuers | Say so in the README; make one real issuer the first post-release item |
| Learning Rust slows everything | P04 runs past double its estimate | Cut P04 to canonical encoding and decision algebra; move invariants to P05 |
| Specification and code drift | A vector passes in one implementation only | The higher source of truth wins; the other is a bug |
| Planning replaces building | A week passes with no commit | Next action is always the lowest-numbered open task |
| Name collision | Clearance fails at P09.1 | Branding lives only in metadata; rename before publishing |

## 11. Decisions that need you

1. Edit and approve the scenarios in 3.3 and the thresholds in 3.2.
2. Licence for the new repository.
3. TLA+ or Stateright for the model.
4. Who the outside user for P07.4 could be. Finding that person early is worth
   more than any later phase.

## 12. First steps, in order

1. Apply `veridian-first-sprint.patch` to Veridian and push it.
2. Create the private Agentropy repo (P02.0).
3. Commit the scenarios and decision rule (P02.1).
4. Continue the Veridian fixes while running the tool comparison (P02.2–P02.4).
