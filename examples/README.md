# Vendor invoice settlement

The accounts-payable example proposes a USD 7,312.50 payment for a vendor invoice. Agentropy checks the signed invoice, approved vendor, and remaining budget before issuing a permit. The mock rail settles the payment in a temporary SQLite database. The Python example retries the permit, checks that it receives the same signed receipt, and verifies it offline using public keys and the original proposal, snapshot, and evidence.

From the repository root, build the executable and install the SDK.

```text
cargo build --locked --release
python -m pip install ./python
```

Run the example with the executable path.

```text
python examples/invoice_payment.py --binary target/release/agentropy
```

On Windows, use `target/release/agentropy.exe`. The SDK can also read `AGENTROPY_BIN` or find `agentropy` on PATH. When working directly from the repository, set `PYTHONPATH` to `python` to use the SDK without installing it.

The output reports DENY for the amount that differs from the signed invoice, followed by ALLOW, COMPLETED, and VERIFIED for the valid invoice. The fixture, generated keys, and payment rail are local to the demonstration.
