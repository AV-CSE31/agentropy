# Agentropy trust model

Agentropy evaluates an untrusted proposed action against a trusted contract, authenticated evidence, and a trusted state snapshot. A permit authorizes an exact action for a bounded interval and binds the evidence and state that supported that authorization. The executor verifies the permit and records one durable dispatch intent. A persisted intent can be reconciled through the bound rail key after expiry or a state change.

## Trust boundaries

| Trusted party | What Agentropy relies on | What compromise breaks |
| --- | --- | --- |
| Policy authority | Supplies the contract, evaluation inputs under its control, and allowed evidence issuers and freshness windows. | A changed contract or issuer list can make an unwanted action eligible for a legitimate permit. |
| Evidence issuer | Signs only facts it is authorized to attest, using the expected key and domain. | Forged or inaccurate claims from a trusted issuer can satisfy contract clauses. A verified signature authenticates attribution. Truth depends on the issuer. |
| Clock | Supplies trusted issuance, redemption, and dispatch time. | An incorrect clock can extend or shorten a permit's effective lifetime. A clock read must never determine the result of a pending recovery lookup. |
| State provider | Supplies an authoritative snapshot and policy version at each freshness check. | An inaccurate snapshot or version can validate actions or permits against stale or false facts. |
| Signing keys | Isolate the private keys for evidence, permits, and receipts and distribute the corresponding public keys through trusted configuration. | Theft enables counterfeit objects for the affected role. Key revocation and rotation require an out-of-band decision by the operator. |
| Credential-holding executor | Verifies signed objects and enforces redemption before using its downstream credentials. Starts an effect only from the successful fresh redemption. | A compromised executor can bypass Agentropy, start an effect outside the recorded intent, or disclose credentials. Enforcement requires limiting direct downstream credentials to trusted executors. |
| Outcome checker | Authenticates rail observations, retains the stable receipt identity, and checks postconditions against the original binding. | Incorrect observations or substituted receipts can certify a false outcome. A valid receipt proves the recorded attestation originated from its signer. |
| Durable store | Atomically writes the redeemed permit and one dispatch intent, preserves revocations, and retains exact-action and receipt bindings through restart. | Tampering, rollback, or divergent copies can erase a revocation, allow duplicate intent, or replace or lose recorded results. The durability assumptions require one authoritative store for each permit. |
| Effect rail | Enforces idempotency for an exact bound key and performs authoritative lookup for it. | A rail that repeats a key can start multiple effects. A rail that cannot resolve an uncertain key leaves the receipt pending or unknown. |

## Untrusted inputs

Agent-generated tool calls, supplied identities, transport metadata, unsigned claims, and learned scores are untrusted. Reject malformed input before canonical binding. Verify signatures and their payload domains before consuming claims. Compare the complete action and snapshot digests at their designated transition boundaries and fail closed when a required fact is unknown. Authenticated evidence comes from an issuer trusted for the exact claim. The Python SDK forwards requests to the same executable and inherits its trust boundary.

## Model boundary

The bounded transition model treats authenticated issuance, exact binding, trusted inputs, and atomic storage updates as its primitives. It explores two executors, one revocation, one snapshot change, expiry, and one crash. A sent action can commit after the executor crashes. Only the original winner can start dispatch, and recovery observes the authoritative effect without starting another. Under fair retry, a reachable committed effect yields its bound receipt. Cryptographic correctness, production rail behavior, and host integrity are separate assumptions.
