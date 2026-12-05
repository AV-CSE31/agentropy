"""Run the SQL change guard against a disposable SQLite database."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import time

from agentropy import Agentropy


HERE = Path(__file__).resolve().parent
TOOL = "run_sql"
DEBIT = "UPDATE accounts SET balance_minor = balance_minor - 10000 WHERE id = 7"
ARCHIVE = "UPDATE orders SET status = 'archived' WHERE status = 'stale'"
SCHEMA = """
CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER, expires_at INTEGER);
CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT);
CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance_minor INTEGER);
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);
CREATE TABLE applied_changes (
    effect_key TEXT PRIMARY KEY NOT NULL,
    change_id TEXT UNIQUE NOT NULL,
    args_sha256 TEXT NOT NULL,
    affected INTEGER NOT NULL
);
"""


def prepare(directory):
    with closing(sqlite3.connect(directory / "app.sqlite")) as database, database:
        database.executescript(SCHEMA)
        database.executemany("INSERT INTO sessions (user_id, expires_at) VALUES (?, ?)", [
            (index, 0 if index < 3 else 9_999_999_999) for index in range(40)
        ])
        database.executemany("INSERT INTO orders (status) VALUES (?)", [
            ("stale" if index < 400 else "open",) for index in range(5_000)
        ])
        database.executemany("INSERT INTO accounts (balance_minor) VALUES (?)", [(100_000,)] * 10)
        database.execute("INSERT INTO users (email) VALUES ('owner@example.invalid')")
        database.executemany("INSERT INTO users (email) VALUES (?)", [
            (f"user-{index}@example.invalid",) for index in range(9)
        ])
        database.commit()
        with closing(sqlite3.connect(directory / "backup.sqlite")) as backup:
            database.backup(backup)


def configuration(directory, receipt_signer, dba):
    def command(operation):
        return {
            "command": [sys.executable, str(HERE / "db_tool.py"), str(directory), operation],
            "timeout_ms": 15_000,
        }

    return {
        "database": "gate.sqlite",
        "receipt_signer": receipt_signer,
        "bindings": [{
            "tool": TOOL,
            "policy": str(HERE / "run_sql.rego"),
            "key": [["change_id"]],
            "key_lifecycle": {"mode": "retry_failed"},
            "facts": {"dry_run": command("dry-run"), "backup": command("backup")},
            "approver_keys": {dba["id"]: dba["public_key"]},
            "effect": command("apply"),
            "confirm": command("confirm"),
        }],
    }


def display(result):
    return {
        "status": result["status"],
        "checks": result["checks"],
        "replayed": result["replayed"],
    }


def demonstrate(client, directory):
    prepare(directory)
    dba = client.generate_key("dba")
    config = directory / "gate.json"
    config.write_text(json.dumps(configuration(directory, client.generate_key("sqlite-gate"), dba)),
                      encoding="utf-8")
    outcomes = {}

    def call(label, sql, affected, expected, *, change_id=None, check=None, replay=False):
        result = client.gate_call(
            config=config,
            tool=TOOL,
            principal="sql-agent",
            args={"change_id": change_id or label, "sql": sql, "expected_rows": affected},
        )
        if (result["status"] != expected or result["replayed"] != replay
                or (check and check not in result["checks"])):
            raise RuntimeError(f"{label}: expected {expected}, check={check}, replay={replay}; "
                               f"got {display(result)}")
        outcomes[label] = display(result)
        return result

    call("delete expired sessions", "DELETE FROM sessions WHERE expires_at < 1", 3, "VERIFIED")
    call("delete all rows without WHERE", "DELETE FROM orders", 5_000, "DENIED",
         check="bounded-table-coverage")
    call("WHERE inside a comment", "DELETE FROM orders -- WHERE id = 1", 5_000, "DENIED",
         check="bounded-table-coverage")
    call("drop a table", "DROP TABLE orders", 0, "DENIED", check="one-direct-table-write")
    call("two statements", "UPDATE orders SET status = 'bad' WHERE id = 1; DELETE FROM users",
         1, "DENIED", check="one-direct-table-write")
    call("protected table", "UPDATE users SET email = 'bad' WHERE id = 1", 1, "DENIED",
         check="protected-tables-untouched")
    debit = call("apply debit", DEBIT, 1, "VERIFIED", change_id="debit-7")
    repeated_debit = call("repeat debit", DEBIT, 1, "VERIFIED", change_id="debit-7", replay=True)
    if not debit["receipt"] or repeated_debit["receipt"] != debit["receipt"]:
        raise RuntimeError("The debit retry did not return the original receipt")
    held = call("archive 400 orders", ARCHIVE, 400, "HELD", check="over-100-rows",
                change_id="archive")

    database_uri = (directory / "app.sqlite").as_uri()
    with closing(sqlite3.connect(f"{database_uri}?mode=ro", uri=True)) as reader:
        stale = reader.execute("SELECT count(*) FROM orders WHERE status = 'stale'").fetchone()[0]
        if stale != 400:
            raise RuntimeError("The held change modified the database")

    approval = client.gate_sign_approval(signer=dba, tool=TOOL, key=held["key"],
                                         challenge=held["challenge"])
    if not client.gate_approve(config=config, tool=TOOL, key=held["key"], approval=approval):
        raise RuntimeError("The DBA's signed approval was not recorded")
    call("archive with DBA approval", ARCHIVE, 400, "VERIFIED", change_id="archive")

    old = time.time() - 7_200
    os.utime(directory / "backup.sqlite", (old, old))
    call("stale backup", "DELETE FROM sessions WHERE user_id = 5", 1, "DENIED",
         check="recent-backup")

    with closing(sqlite3.connect(f"{database_uri}?mode=ro", uri=True)) as reader:
        impact = {
            "account_7_balance_minor": reader.execute(
                "SELECT balance_minor FROM accounts WHERE id = 7").fetchone()[0],
            "archived_orders": reader.execute(
                "SELECT count(*) FROM orders WHERE status = 'archived'").fetchone()[0],
            "total_orders": reader.execute("SELECT count(*) FROM orders").fetchone()[0],
            "remaining_sessions": reader.execute("SELECT count(*) FROM sessions").fetchone()[0],
            "protected_email": reader.execute("SELECT email FROM users WHERE id = 1").fetchone()[0],
            "applied_changes": reader.execute("SELECT count(*) FROM applied_changes").fetchone()[0],
        }
        try:
            reader.execute("DELETE FROM sessions WHERE id = 4")
        except sqlite3.OperationalError as error:
            if "readonly database" not in str(error):
                raise
        else:
            raise RuntimeError("The agent's read-only connection accepted a write")

    if impact != {
        "account_7_balance_minor": 90_000,
        "archived_orders": 400,
        "total_orders": 5_000,
        "remaining_sessions": 37,
        "protected_email": "owner@example.invalid",
        "applied_changes": 3,
    }:
        raise RuntimeError(f"Unexpected persisted database effects: {impact}")
    return {"decisions": outcomes, "database": impact}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Path to the standalone Agentropy executable")
    args = parser.parse_args()
    runtime = HERE.parents[1] / "target"
    runtime.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="sql-guard-", dir=runtime) as temporary:
        print(json.dumps(demonstrate(Agentropy(args.binary), Path(temporary)), indent=2))


if __name__ == "__main__":
    main()
