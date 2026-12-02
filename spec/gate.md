# Agentropy action gate v1

The gate stands between an agent and a tool that changes something. For each call it fetches facts, decides, claims a key, runs the effect once, and confirms the result. It holds no knowledge of any domain: a **binding** supplies that for one tool.

## Binding and request

1. A binding names a `tool` and supplies: `facts`, a set of named read-only sources; a `policy` in Rego; a `key`, one or more paths into the arguments; an optional `quota`; an `effect`; and a `confirm` source. A path is a list of object member names and array indices.
2. A request is `{tool, principal, args}`. `principal` is an identifier and `args` is an object. Arguments follow the [protocol's](protocol.md) JSON rules: numbers are signed 64-bit integers. The gate does not authenticate `principal`.
3. The **key** is the canonical JSON list of the argument values at the key paths. Each must be a string or an integer. The key names what may happen at most once for this tool. A request whose key cannot be formed is an error.
4. Sources and effects receive `{tool, principal, args, key}`. The effect must pass `key` to the downstream system as its idempotency key.

## A key that is already claimed

5. If the ledger holds the key, the gate reads no facts and never runs the effect. Different arguments under the same key give DENIED with `KEY_CONFLICT`. A stored final result is returned with `replayed` set. A claim with no final result is settled by rule 12 from the stored request.

## Decide

6. Each fact source is read once. A source that fails, times out, or returns JSON outside the protocol's rules is recorded in `unavailable` and its fact is absent from the policy input. A failed source never yields a default value.
7. The quota's `scope` paths select a running total. `ledger.used` is the sum of `amount` over claimed keys in that scope, and `ledger.count` is their number. With `window_seconds`, only keys claimed within that many seconds count. Without an `amount` path each call adds one. Released keys do not count.
8. The policy input is `{tool, principal, args, facts, unavailable, ledger, now}`, plus `approval: {by}` once someone has approved these exact arguments. `approval` is absent until then.
9. `data.gate.pre` must be `{required, passed, hold}`: lists of check names. `required` must not be empty. Every required check must appear in `passed`, otherwise the result is DENIED with `CHECKS_UNMET` and the unmet names. A check that cannot be evaluated is absent from `passed`. A malformed result or a policy error is an error and nothing runs.
10. If all required checks pass and `hold` is not empty, the result is HELD with `APPROVAL_REQUIRED`, and the request is stored. `gate-approve` records an approver for the stored arguments. A later request with different arguments discards that approval.

## Claim, run, confirm

11. The claim is one write transaction. It fails over to rule 5 if the key now exists, and repeats rules 7 to 10 if the totals differ from those the policy saw. Only the caller whose claim succeeds runs the effect, once.
12. The gate then reads `confirm` and evaluates `data.gate.post`, whose input is the request plus `observed`. Postconditions may use only the request and the observation.

| Effect call | Confirmation | Result |
| --- | --- | --- |
| any | every postcondition proven | VERIFIED |
| succeeded | a postcondition unmet | VIOLATED |
| failed, or a later caller | a postcondition unmet | UNKNOWN, `EFFECT_UNCONFIRMED` |
| any | unreadable, or over 256 KiB | UNKNOWN, `CONFIRM_UNAVAILABLE` |
| any | policy error | UNKNOWN, `POSTCONDITION_ERROR` |

13. VERIFIED and VIOLATED are final. The first final result stored for a key is the result of every later call. UNKNOWN keeps the key claimed. A later call settles it by rule 12 alone, and reports VERIFIED when the effect is observed.
14. `gate-release` frees a key in UNKNOWN. Only an operator who has established that the effect did not happen should use it: releasing a key whose effect did happen allows a duplicate.

## Receipt

15. A final result carries a DSSE envelope of type `application/vnd.agentropy.action.v1+json`, signed as in the protocol. Its body holds `tool`, `key`, the `decision` (`principal`, `args_digest`, a digest of each fact, `unavailable`, `required`, `passed`, `ledger`, `approved_by`, `decided_at`), `effect`, `observed`, the `post` checks, and the `verdict`.
16. `gate-verify` authenticates a receipt under configured public keys and checks that it is for the given tool and exact arguments. A receipt shows what the gate checked and observed. Whether a fact was true depends on its source.

## What the gate does not establish

17. Facts are read before the claim and the effect runs after it. A fact can change in between. Bindings whose downstream system can enforce a precondition should pass it in the effect.
18. The gate controls only calls that pass through it. An agent holding the downstream credentials can bypass it.
19. Arithmetic in a policy is exact while every value fits in 64 bits. Running totals are summed by the ledger, which fails closed on overflow.
20. DENIED and HELD results are not signed and are not stored, apart from the held request itself.
