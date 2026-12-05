# Agentropy: plan for a generic action gate

Revision 2, 2 December 2026. Replaces the scope of P04 to P07 in
`AGENTROPY_PLAN.md`. Based on the audit of `AV-CSE31/agentropy` at `88826d8`,
a review of current tools, and a two-domain spike.

## Status at M1

This record describes the M1 milestone. See the [current gate specification](spec/gate.md)
and [adapter setup](python/README.md) for the subsequent implementation.

| Part | State |
|---|---|
| A1 audit findings pinned | Done: `tests/permit_path_gaps.rs` asserts today's behaviour of the permit path; `tests/gate.rs` asserts the wanted behaviour through the gate |
| A2 README corrected | Done |
| A3 model check in CI | Done. The memo's reference to commit `4e8b4a8` is left for its author to resolve |
| T1 Rego engine | Done: `regorus`, see `comparisons/rego-engine/README.md` |
| M1 generic gate | Done, with one change: fact sources and effects are local commands only. HTTP sources are deferred; a command can wrap one |
| T2, T3, T4 | Not started |
| M2 real effects and service mode | Not started |
| M3 two real bindings | Not started |
| M4 outside user | Not started |

The spike became `examples/gate/` and the gate's tests.

## 1. What a generic tool has to do

Payments were one example. The general problem is the same for any tool call
that changes something: the agent proposes, and something other than the agent
must check the proposal against the real world, do it once, and confirm it.

A generic tool does five things for every such call and knows nothing about the
domain:

| Step | What the gate does | What the user supplies per tool |
|---|---|---|
| 1. Fetch facts | Reads the system of record itself. The agent never supplies facts. | Which lookups to run (a read-only HTTP call, query, or tool) |
| 2. Decide | Runs a policy over the proposal, the facts and its own ledger. Result: allow, deny, or hold for a human. | The policy |
| 3. Claim | Records a business key (the thing that must happen at most once) before acting. | Which fields form the key, for example the invoice ID |
| 4. Execute once | Forwards the call with that key as the idempotency key, using credentials only the gate holds. | Nothing; it is the original tool call |
| 5. Confirm | Reads back what happened, checks it against the proposal, and writes a signed receipt. | Which read confirms the result |

One set of these five answers for one tool is a **binding**. A new domain is a
new binding, not new code.

Three things fall out of this shape and were missing in the audited repository:

- **Duplicates are blocked by the key**, not by the permit. Paying one invoice
  three times fails at step 3.
- **Budgets and rate limits come from the gate's own ledger**, because it knows
  what it executed. No external state has to be kept in step.
- **Facts are fetched, not signed per request.** Signed evidence becomes one
  kind of fact source, used where signatures already exist.

## 2. Current tools: what each does and what to take

Checked on 2 December 2026. "Not described" means the source I read does not
mention it; it is not proof of absence.

| Category | Examples | What it does | Fetches facts | Once-only and recovery | Confirms outcome | Take from it |
|---|---|---|---|---|---|---|
| Policy engines | OPA 1.23, Cedar 4.15 | Evaluate a policy over input you give them | No. You supply the input | No | No | Use as the policy language. Do not invent one |
| Agent governance | Microsoft Agent Governance Toolkit (public preview) | Sits between MCP client and servers; YAML, Rego or Cedar policy per call; hash-chained audit log; "require approval" verdict | Not described | Not described | Inspects response content only | The interception point and the audit-log shape |
| Cloud gateway policy | Amazon Bedrock AgentCore Policy (GA March 2026) | Cedar over user, tool and arguments at the gateway; default deny | Cedar cannot look anything up. A Lambda interceptor must inject data first | Not described | Not described | Confirms the pattern: lookups happen beside the policy, not in it |
| Open gateways | agentgateway (Rust, Apache-2.0, Linux Foundation) | Proxy for MCP, agent-to-agent and LLM traffic; JWT, role rules, external authorization hook | Not described | Retries only | Not described | A possible host: run Agentropy behind its authorization hook |
| Framework approvals | LangChain human-in-the-loop middleware, OpenAI Agents SDK approvals | Pause a tool call for a person to approve, edit or reject | No | No | No | The approval flow. Do not rebuild a UI |
| Durable execution | Temporal, Restate, DBOS | Resume a workflow after a crash | No | Yes, for the workflow. Your own 2 December tests show the gap between the external commit and the checkpoint is still the integrator's job | No | Optional backend later. SQLite is enough now |
| Signed receipts | Agent Receipts (obsigna), and several similar small projects | MCP proxy that signs and hash-chains a record of each call | No | No | Records a status; does not check it | Consider emitting their receipt format instead of a private one |
| Domain protocols | Agent Payments Protocol (AP2, v0.1) | User-signed mandates that bind items, amount and merchant for agent purchases | n/a | n/a | Used for disputes | Payments is getting its own industry answer. Do not lead with it |
| Signed evidence that already exists | Sigstore and in-toto: PyPI provenance, build attestations | A signed statement about an artifact digest | n/a | n/a | n/a | A ready fact source for deploy and dependency actions |
| MCP tool annotations | `readOnlyHint`, `destructiveHint`, `idempotentHint` | Hints a server declares about its tools | n/a | n/a | n/a | Use to pick which tools need a binding. They are untrusted hints, not enforcement |

**The gap.** Every tool above answers "may this agent call this tool with these
arguments". None of the ones I read fetches the facts, enforces once-only by
business key, or checks the result. One vendor write-up says the same of the
AuthZEN authorization standard: how the decision point gets its facts is left
open.

**The honest limit.** Each missing piece is small. The value is the
combination, packaged so a binding is a config file. A platform could add it,
and signed receipts alone are already a crowded space.

**The closest proven pattern** is the Kubernetes admission controller: a
gateway that looks up or verifies signed facts about an object before admitting
it. Agentropy is that pattern for agent tool calls, plus once-only and confirm.

## 3. What the spike showed

The spike was one Python file whose generic gate was 81 lines with no domain
code. It used real OPA 1.23.0 with ordinary user-written Rego. Two bindings,
accounts payable and deployments, ran against in-memory mock systems.

| Case | Accounts payable | Deployments |
|---|---|---|
| Proposal disagrees with the facts | Inflated amount: DENY | Tests failed: DENY |
| No such record | Unknown invoice: DENY | Digest never attested: DENY |
| Same person on both sides | Requester is approver: DENY | Author approved own change: DENY |
| Needs a human | Over 5,000: HOLD, then runs after approval | Change freeze: HOLD |
| Repeat | Same invoice again: DENY | Same digest again: DENY |
| Running total | Third invoice passes daily budget: DENY | Third production deploy: DENY |
| A different valid item | Executes and verifies | Executes and verifies |
| Result differs from proposal | Settled one unit short: VIOLATED | Old digest still running: VIOLATED |

The first three rows of failures in the audit (repeat payment, budget never
decreasing, only the demo invoice working) do not occur in this shape.

**Three lessons from building it:**

1. **Deny rules fail open.** My first policy used Rego `deny` rules. An ERP
   record with no amount field made the comparison undefined, no rule fired,
   and the payment executed. Policies must list required checks that each have
   to be proven. The repository's three-valued clause result already has this
   property; keep it.
2. **The key belongs to the business object.** Whether "same digest again" is a
   duplicate or a legitimate redeploy is the binding author's decision.
3. **Approval is state.** The spike keeps approvals in memory. A real gate
   needs them in the ledger.

**What the spike does not show:** real systems, signing, crash recovery,
concurrency, or a real agent. The repository already has the last four for
permits.

I also fetched a real attestation: PyPI serves an in-toto statement with a
Sigstore certificate for `sigstore-4.6.0-py3-none-any.whl`. I decoded it but
did not verify the signature. The repository's verifier accepts only Ed25519
keys configured by hand, so it cannot use this evidence yet.

## 4. Target design

**Keep from the repository.** These are sound and tested:

- Permit lifecycle: single use, revocable before use, recoverable after a crash.
- The SQLite store and its atomic claim.
- The TLA+ model and its three mutation checks.
- Signed receipts and the offline verifier.
- Canonical encoding and exact integers.

**Change.**

| Today | Becomes | Why |
|---|---|---|
| Private five-operator JSON clause language, compiled Rego blob | User-written Rego in the required-checks shape | No negation today; users cannot write policy |
| Evidence signed over the action digest and snapshot | Fact sources the gate calls itself; each fact's hash goes in the receipt | No real system signs per proposal |
| Signature checking limited to hand-configured Ed25519 | Signed attestations as one fact-source type | Use evidence that already exists |
| Idempotency key derived from the permit | Key derived from fields the binding names | Stops repeats across permits |
| Static state in a config file | Ledger the gate maintains: keys, totals, counts, approvals | Budgets must move |
| `execute` hardwired to a mock rail | Forward the original tool call upstream | Makes real effects possible from any language |
| CLI that reads private keys from a caller-supplied file | Long-running service that alone holds keys and upstream credentials | There is no trust boundary today |

**How it is deployed.** In order of preference, to be settled by trial T2:

1. A standalone MCP proxy: the agent connects to Agentropy, Agentropy connects
   to the real MCP servers. Tools without a binding pass through or are
   blocked, by configuration.
2. Behind an existing gateway through its external authorization hook.
3. A Rust library, as now.

## 5. Work plan

Sizes are my estimates, not measurements: **S** up to a day, **M** two to four
days, **L** one to two weeks. Each task is done when its check passes on a
pushed commit.

### A. Pin the audit findings (S)

| ID | Task | Check |
|---|---|---|
| A1 | Add failing tests: same invoice under a new action ID; a second valid invoice; a "not equal" rule; budget after two payments | Four tests fail on `88826d8` for the stated reason |
| A2 | Correct the README: demo only, mock rail, no trust boundary yet | No sentence claims behaviour the tests contradict |
| A3 | Fix the memo's reference to commit `4e8b4a8`; add the model check to CI | CI runs the model; the cited commit exists or the text says why not |

### T. Trials, one day each, written up in a paragraph (S each)

| ID | Question | Pass |
|---|---|---|
| T1 | Can user Rego run inside the Rust binary without a compiled blob? Try the `regorus` interpreter against an OPA sidecar | The spike's two policies give identical results in both; pick one |
| T2 | Own proxy or existing gateway? Build a pass-through MCP proxy with the Rust SDK; separately check whether agentgateway's authorization hook sees tool arguments and can run a step after the call | A real MCP client calls a real server through the chosen path |
| T3 | Can existing signed evidence be verified? Verify the PyPI attestation with `sigstore-rs` | Signature and certificate identity verify offline, or the blocker is recorded |
| T4 | Reuse a receipt format? Compare the repository's receipt with the Agent Receipts specification | Decision: adopt, map, or keep, with the reason |

### M1. The generic gate (L)

| ID | Task | Check |
|---|---|---|
| M1.1 | Binding file format: tool, fact sources, policy path, key fields, quota scope, confirm read | The two spike bindings are expressed as files |
| M1.2 | Fact sources: HTTP GET and local command, with timeout; a failed fetch is a missing fact | A dead source produces DENY or HOLD, never ALLOW |
| M1.3 | Policy in the required-checks shape, by the T1 choice | The missing-field case is denied |
| M1.4 | Ledger: key claim, totals, counts, approvals, in the existing SQLite store | Sixteen concurrent calls with one key produce one effect |
| M1.5 | Port the spike | All 19 spike cases give the same results through the Rust service |

**Gate.** M1.5 passes and the four A1 tests pass.

### M2. Real effects (L)

| ID | Task | Check |
|---|---|---|
| M2.1 | Service mode: the gate holds keys and upstream credentials; clients get neither | A client with full access to its own files cannot mint a permit |
| M2.2 | Forward the tool call by the T2 path, with the key as idempotency key | One real tool call executes through the gate |
| M2.3 | Join to the existing permit lifecycle: crash after the upstream commit, then retry | Same receipt, one effect |
| M2.4 | Hold and approve: a held call is stored and can be approved or rejected out of band | Approval survives a restart |

### M3. Two real bindings in different domains (L)

Use systems with free test modes. My suggestions; change them if you have
better access elsewhere.

| ID | Binding | Facts | Check |
|---|---|---|---|
| M3.1 | Merge or deploy through a GitHub MCP server | Check runs, reviews, build attestation | Unreviewed, untested and repeated merges are refused on a real test repository |
| M3.2 | Refund through a payment provider's test mode | The original charge, prior refunds | Over-refund and repeated refund are refused; the provider's record matches the receipt |

**Gate.** Both bindings run against the real test systems from a real agent.

### M4. One outside user (S to M)

A person who is not you writes a third binding for a tool they use. Record the
time taken and every place they got stuck. If nobody will, stop and revisit.

## 6. Risks

| Risk | Sign | Response |
|---|---|---|
| The agent bypasses the gate | The agent holds an upstream credential | State the rule: credentials live only in the gate. Refuse to call it enforcement otherwise |
| Facts are wrong at the source | A binding passes on bad data | The receipt records each fact's source and hash. Agentropy proves what was checked, not that it was true |
| Writing bindings is the real cost | The outside user stalls in M4 | Ship bindings for two or three common MCP servers |
| Tool arguments change shape | Checks become unmet after an upstream update | Required checks fail closed, so this is an outage, not a leak. Version bindings |
| A platform ships the same thing | A gateway adds lookups, keys and confirm | Stay small and embeddable; be the component they call |
| Planning replaces building again | A week with no commit | The next action is always the lowest open task |

## 7. Not in scope

- A policy language, an approval UI, a workflow engine, an agent framework.
- Prompt-injection detection or model output filtering.
- Payment-network protocols such as AP2.
- Agentropy Dynamics.
- Performance claims.

## 8. Decisions that need you

1. Confirm the reshaping in section 4, in particular dropping per-request
   signed evidence as the default.
2. Pick the two real systems for M3.
3. Name a candidate for M4 now.

## Sources

- [Securing MCP: a control plane for agent tool execution](https://developer.microsoft.com/blog/securing-mcp-a-control-plane-for-agent-tool-execution/) (Microsoft)
- [Policy in Amazon Bedrock AgentCore is now generally available](https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available) and [Policy and Lambda interceptors in AgentCore Gateway](https://aws.amazon.com/blogs/machine-learning/secure-ai-agents-with-policy-and-lambda-interceptors-in-amazon-bedrock-agentcore-gateway/) (AWS)
- [agentgateway introduction](https://agentgateway.dev/docs/about/introduction)
- [Authorizing MCP tool calls at the gateway or inside the proxy](https://cerbos.dev/blog/authorizing-mcp-tool-calls-at-the-gateway-or-inside-the-proxy) (Cerbos)
- [Tool annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/) (Model Context Protocol blog)
- [Agent Payments Protocol specification](https://ap2-protocol.org/specification)
- [Agent Receipts (obsigna)](https://github.com/agent-receipts/obsigna)
- [LangChain human-in-the-loop](https://docs.langchain.com/oss/python/langchain/human-in-the-loop) and [OpenAI guardrails and approvals](https://developers.openai.com/api/docs/guides/agents/guardrails-approvals)
- Durable execution and signed-format results: `comparisons/lifecycle/README.md` and `comparisons/formats/README.md` in the Agentropy repository
