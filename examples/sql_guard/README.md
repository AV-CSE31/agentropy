# SQL change guard

The example binds Agentropy to a disposable SQLite database with synthetic
accounts, sessions, orders, and users. Run it from the repository root after
building Agentropy and installing the Python SDK.

```text
cargo build --locked --release
python -m pip install ./python
python examples/sql_guard/demo.py --binary target/release/agentropy
```

Use `target/release/agentropy.exe` on Windows. The script creates and cleans up
its database, backup, and ledger under `target/`. An assertion failure exits
with a nonzero status.

| Proposal | Result |
| --- | --- |
| Delete three expired sessions | VERIFIED |
| Delete all orders, with or without a `WHERE` in a comment | DENIED |
| Drop a table or submit two statements | DENIED |
| Update the protected `users` table | DENIED |
| Archive 400 orders | HELD, then VERIFIED after the DBA signs the approval challenge |
| Retry a debit | VERIFIED with the original receipt and a single debit in SQLite |
| Write with a two-hour-old backup | DENIED |

## The binding

The client sends `change_id`, `sql`, and `expected_rows`. In [the fact
command](db_tool.py), SQLite's authorizer records the table and operation while
the statement runs in a transaction. The command reads the affected-row count
and table size, then rolls back. It accepts a single direct write to the demo
schema, with only reads needed by that statement. The [Rego policy](run_sql.rego)
requires the row count to match the proposal, updates and deletes to cover at
most half of the table, protected tables to stay untouched, and a recent SQLite
backup. [SQLite authorizer reference](https://www.sqlite.org/c3ref/set_authorizer.html)

The effect command rechecks these conditions under a write transaction. If
they changed, it rolls back and returns `no_effect`. A successful change and its
execution key, change ID, and argument digest commit together. The change ID
is unique in the application database, so a retry with the same ID and proposal
can recover the prior result even when the gate assigns a new execution key.
Confirmation reads that row and checks its argument digest.

The demo uses generated keys and a read-only SQLite connection to check the
result. SQLite has no database roles. In a deployment, run the gate and its
writer under an OS identity with exclusive write access to the database and its
directory. Give the agent read access through its own restricted identity or a
read-only service. Keep the gate config, the SQLite adapter, and the ledger in
the trusted process boundary. The DBA's signing key belongs to the DBA.
