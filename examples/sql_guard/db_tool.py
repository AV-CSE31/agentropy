"""Trusted SQLite fact, effect, and confirmation commands for the demo binding."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import time


TABLES = ("accounts", "orders", "sessions", "users")
PROTECTED = {"users"}
WRITES = {
    sqlite3.SQLITE_DELETE: "delete",
    sqlite3.SQLITE_INSERT: "insert",
    sqlite3.SQLITE_UPDATE: "update",
}
ROW_DELTA = {"delete": -1, "insert": 1, "update": 0}
BACKUP_MAX_AGE = 3600


class Rejected(Exception):
    """The proposed statement can be discarded before commit."""


def backup_age(directory):
    age = time.time() - (directory / "backup.sqlite").stat().st_mtime
    return -1 if age < 0 else int(age)


def row_count(database, table):
    # Table names come from TABLES or SQLite's authorizer after matching TABLES.
    return database.execute(f'SELECT count(*) FROM "main"."{table}"').fetchone()[0]


def measure(database, sql):
    """Stage one statement in the caller's transaction and report its impact."""
    sizes = {table: row_count(database, table) for table in TABLES}
    writes = set()

    def authorize(action, table, _column, schema, indirect):
        if indirect is None:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if schema == "main" and table in TABLES:
                if action == sqlite3.SQLITE_READ:
                    return sqlite3.SQLITE_OK
                if action in WRITES:
                    writes.add((table, WRITES[action]))
                    return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    before = database.total_changes
    database.set_authorizer(authorize)
    try:
        # Exhaust the cursor so SQLite can finish statements with RETURNING.
        for _ in database.execute(sql):
            pass
    except (sqlite3.Error, ValueError) as error:
        raise Rejected("statement_not_allowed") from error
    finally:
        database.set_authorizer(None)

    if len(writes) != 1:
        raise Rejected("expected_one_direct_table_write")
    (table, operation), = writes
    affected = database.total_changes - before
    if row_count(database, table) - sizes[table] != ROW_DELTA[operation] * affected:
        raise Rejected("unexpected_change_in_table_size")
    return {
        "table": table,
        "operation": operation,
        "rows_affected": affected,
        "table_rows": sizes[table],
    }


def rollback(database):
    if database.in_transaction:
        database.execute("ROLLBACK")


def dry_run(database, args):
    if (
        not isinstance(args.get("sql"), str)
        or not isinstance(args.get("change_id"), str)
        or not args["change_id"]
        or type(args.get("expected_rows")) is not int
    ):
        return {"rejected": "invalid_arguments"}
    database.execute("BEGIN IMMEDIATE")
    try:
        return measure(database, args["sql"])
    except Rejected as error:
        return {"rejected": str(error)}
    finally:
        rollback(database)


def fingerprint(args):
    data = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def record(database, change_id):
    return database.execute(
        "SELECT args_sha256, affected FROM applied_changes WHERE change_id = ?", (change_id,)
    ).fetchone()


def apply(database, directory, key, args):
    digest = fingerprint(args)
    change_id = args["change_id"]
    database.execute("BEGIN IMMEDIATE")
    try:
        prior = record(database, change_id)
        if prior:
            if prior != (digest, args["expected_rows"]):
                raise Rejected("effect_key_conflict")
        else:
            facts = measure(database, args["sql"])
            rows = facts["rows_affected"]
            if rows <= 0 or rows != args["expected_rows"]:
                raise Rejected("row_count_changed")
            if facts["table"] in PROTECTED:
                raise Rejected("protected_table")
            if facts["operation"] != "insert" and rows * 2 > facts["table_rows"]:
                raise Rejected("change_now_covers_most_of_table")
            try:
                age = backup_age(directory)
            except OSError as error:
                raise Rejected("backup_unavailable") from error
            if not 0 <= age <= BACKUP_MAX_AGE:
                raise Rejected("backup_too_old")
            database.execute(
                "INSERT INTO applied_changes VALUES (?, ?, ?, ?)", (key, change_id, digest, rows)
            )
    except Rejected as error:
        rollback(database)
        return {"outcome": "no_effect", "reason": str(error)}

    # A failure here is ambiguous to the gate. Confirmation looks up the record.
    database.execute("COMMIT")
    return {}


def main():
    directory, operation = Path(sys.argv[1]).resolve(), sys.argv[2]
    request = json.load(sys.stdin.buffer)
    args = request["args"]
    # The gate key is retained across recovery, including process restarts.
    key = request.get("execution_key", request["key"])

    if operation == "backup":
        result = {"age_seconds": backup_age(directory)}
    else:
        database_path = (directory / "app.sqlite").as_uri()
        mode = "ro" if operation == "confirm" else "rw"
        with closing(sqlite3.connect(f"{database_path}?mode={mode}", uri=True,
                                     isolation_level=None, timeout=10)) as database:
            database.execute("PRAGMA trusted_schema = OFF")
            database.execute("PRAGMA foreign_keys = ON")
            if operation == "dry-run":
                result = dry_run(database, args)
            elif operation == "apply":
                result = apply(database, directory, key, args)
            elif operation == "confirm":
                prior = record(database, args["change_id"])
                matches = prior is not None and prior[0] == fingerprint(args)
                result = {"applied": matches, "rows": prior[1] if matches else None}
            else:
                raise ValueError(f"Unknown SQL guard operation {operation}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
