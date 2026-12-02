# G2 decision

**Extend OPA.** The 12 scenarios and threshold were frozen in commit `4e8b4a8`. No scenario was classified as “cannot express” in all three tools. The rule requires at least four sharing a mechanism, so the standalone kernel does not qualify. All three fairness controls passed natively in each tool. Each tool passed all 25 baseline and variant cases with the integrations listed below.

| Scenario | Microsoft Agent Governance Toolkit 5.0.0 | Cedar 4.15.0 | OPA 1.23.0 |
| --- | --- | --- | --- |
| S01 · transaction ceiling | Native | Native | Native |
| S02 · approved payee | Native | Native | Native |
| S03 · signed invoice amount | Custom | Custom | Custom |
| S04 · evidence freshness | Custom | Custom | Custom |
| S05 · daily aggregate | Custom | Custom | Native |
| S06 · exact conservation | Custom | Custom | Native |
| S07 · receipt postcondition | Custom | Custom | Custom |
| S08 · production role | Native | Native | Native |
| S09 · tested artifact digest | Custom | Custom | Custom |
| S10 · revoke before redemption | Custom | Custom | Custom |
| S11 · recover a committed effect | Custom | Custom | Custom |
| S12 · committed change scope | Custom | Native | Native |

“Custom” means “needs custom code” from the preregistration. The engine remains the authority for the policy checks in each tested integration. OPA is the closest fit by native coverage of the frozen fixtures, at six scenarios versus four and three. It directly handles the two exact numeric scenarios, including the one-unit mismatch at the magnitude tested in S06. [OPA code and results](opa/README.md), [Cedar code and results](cedar/README.md), [Microsoft code and results](microsoft/README.md)

## Extension scope

OPA owns the policy verdict and exact numeric relations expressed in Rego. The Rust extension validates and canonically binds the action, contract, evidence and trusted snapshot. It authenticates signed inputs before publishing their claims to OPA. It manages permits, captures observed outcomes and offers offline verification. The executor keeps its authority over the durable state change. P04–P06 in the project plan reflect this scope.

Use DSSE for permits and receipts with distinct versioned payload types. Both DSSE and Biscuit passed the offline authenticity and exact-action binding checks. Each accepted a second stateless presentation, so consumption requires durable state with either format. The fixtures require no token attenuation, and DSSE supports both artifacts through one format. [Signed format checks](formats/README.md)

Use a minimal SQLite outbox for the initial synthetic integration. Restate, Temporal and DBOS each recovered the committed result and returned UNKNOWN when the mock rail had no commit. Each depended on the shared atomic authority transaction and the idempotent rail's lookup. SQLite owns that transaction in the comparison and the synthetic integration needs no workflow server. Use conditional redemption to write the intent once and bind lookup to the original action and permit. G4 still gates persistence work. [Durable execution checks](lifecycle/README.md)

The comparison establishes functional behavior for the frozen scenarios. The standalone deployment embeds the compiled Rego module. Agentropy's own model and vectors determine G3 before implementation.
