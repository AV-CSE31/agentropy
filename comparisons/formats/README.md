# Signed format comparison (P02.4)

Tested `securesystemslib` 1.6.0, `biscuit-python` 0.4.0, and `cryptography` 49.0.0 with CPython 3.12.6. Run in an isolated Python environment from the repository root.

```console
python -m pip install securesystemslib[crypto]==1.6.0 biscuit-python==0.4.0 cryptography==49.0.0
python comparisons/formats/test_formats.py
```

All three tests passed. The checks use synthetic actions, fresh local signing keys, and an offline verifier supplied with public keys.

| Candidate | Exact bytes and action binding | Offline check | Single use |
| --- | --- | --- | --- |
| DSSE permits and receipts | A separately constructed DSSE envelope verified. Changing the signed bytes, signed type, or the action supplied to the binding check was rejected. | Secure Systems Library verified both types under the configured issuer and rejected a foreign key. | The same permit verified twice. Consumption requires durable state outside the envelope. |
| Biscuit permits | An authority-block check bound the SHA-256 digest of the action. Changing one minor unit denied authorization. | The Biscuit SDK parsed and authorized offline under the trusted root and rejected a foreign root. | Independent authorizers accepted the same token twice. Consumption requires durable state outside the token. |

The fixture checks show that DSSE can carry a versioned permit and receipt under one verification format. Biscuit adds authorization logic within the token, while the scenarios still require an external atomic redemption record. [DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md), [Biscuit Python documentation](https://python.biscuitsec.org/)
