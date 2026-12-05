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

## Action gate

`gate/run.py` drives one gate through two bindings: `pay_invoice` and `deploy`. The policies are [`gate/pay_invoice.rego`](gate/pay_invoice.rego) and [`gate/deploy.rego`](gate/deploy.rego). [`gate/mock_systems.py`](gate/mock_systems.py) stands in for the ERP, bank, CI system and cluster, and the gate runs it as a separate process for every fact, effect and confirmation.

```text
python examples/gate/run.py --binary target/release/agentropy
```

The script checks each result and exits with an error if any differs. It prints one line per call, for example:

```text
  inflated amount                              DENIED    amount-matches-invoice
  correct amount, over 5,000.00                HELD      human-approval-over-threshold
  same call after a human approved             VERIFIED
  same invoice again                           VERIFIED
  third large invoice passes the daily budget  DENIED    within-daily-budget
  bank settles one unit short                  VIOLATED  settled-amount-matches
```

"Same invoice again" returns the first receipt and pays nothing. To bind a tool of your own, copy one binding from `configuration()` in `run.py`, point its commands at your systems, and write the checks in Rego.
