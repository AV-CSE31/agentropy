# Standalone acceptance vectors

`protocol.json` fixes expected canonical bytes and SHA-256 digests, a decision truth table for every ordered sequence of up to three clause statuses, and Ed25519 DSSE verification cases. The three signed envelopes use the public test seed from the [first RFC 8032 Ed25519 test case](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1). The rejected envelopes change a signed amount, the declared payload type, or the verifier's key. The test seed has no authority outside these fixtures.

The `contracts` directory maps S01–S12 to the standalone contract shape. The comparison inputs in `scenarios/scenarios.json` remain frozen. A standalone action places scenario arguments under `params`. An authenticated evidence record exposes its timestamp as `issued_at` and verified assertions under `claims`.

| Scenario | Input supplied by the standalone host |
| --- | --- |
| S02 | The action represents the proposed recipients as a list, including the single-recipient case. The snapshot supplies the approved payee list. |
| S04 | The fixture's evaluation time is 1,400 and its last ledger update was 1,300. The example contract uses a 100-second freshness window. The signed invoice remains bound to the accepted snapshot. |
| S05 | The trusted state provider selects settled records for the actor, currency and ledger day, deduplicates by record ID and includes the proposal amount at index zero. The contract checks the scope and binds that entry to the exact action before summing the projection. |
| S07 | The authenticated receipt supplies the outcome. The executor verifies receipt and permit binding before the postconditions compare amount, currency, payee and settlement status. |
| S08 | The snapshot supplies the independently authenticated actor and role list. The contract binds the proposed actor and checks the required production role. |
| S10 and S11 | Approval evidence authorizes the exact deployment. The permit protocol controls revocation, dispatch, and lookup after a crash. |

Run the standalone development oracle with Python, `cryptography`, and `jsonschema` installed.

```console
python scripts/check_vectors.py
```

The oracle verifies the vectors and validates each example against the [contract schema](../spec/contract.schema.json). Production execution uses the standalone Rust implementation.
