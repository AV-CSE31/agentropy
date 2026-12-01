"""S10/S11 fixture authority, clock, and idempotent synthetic deployment rail."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

CRASH_EXIT = 87
RESULT_PREFIX = "AGENTROPY_RESULT="
FIXTURES = Path(__file__).resolve().parents[2] / "scenarios" / "scenarios.json"


def cases():
    document = json.loads(FIXTURES.read_text(encoding="utf-8"))
    for baseline in document["scenarios"]:
        if baseline["id"] not in ("S10", "S11"):
            continue
        variants = baseline["variants"]
        for variant in [{"id": "baseline", "set": {}, "expected": baseline["expected"]}, *variants]:
            candidate = json.loads(json.dumps(baseline))
            del candidate["variants"], candidate["expected"], candidate["requirements"]
            for pointer, value in variant["set"].items():
                target = candidate
                *parents, last = pointer.lstrip("/").split("/")
                for part in parents:
                    target = target[int(part) if isinstance(target, list) else part]
                target[int(last) if isinstance(target, list) else last] = value
            yield f"{baseline['id']}/{variant['id']}", candidate, variant["expected"]


@contextmanager
def transaction(path, *, write=False):
    with closing(sqlite3.connect(path, timeout=15)) as db, db:
        if write:
            db.execute("BEGIN IMMEDIATE")
        yield db


def initialize(directory, case):
    (directory / "fixture.json").write_text(json.dumps(case), encoding="utf-8")
    with transaction(directory / "authority.sqlite3", write=True) as db:
        db.execute(
            "CREATE TABLE permits (id TEXT PRIMARY KEY, action_key TEXT, status TEXT NOT NULL)"
        )
        db.execute("CREATE TABLE dispatch_intents (permit_id TEXT PRIMARY KEY, action_key TEXT)")
    with transaction(directory / "rail.sqlite3", write=True) as db:
        db.execute("CREATE TABLE effects (action_key TEXT PRIMARY KEY, receipt_id TEXT NOT NULL)")
        db.execute("CREATE TABLE dispatch_calls (at INTEGER NOT NULL)")


def set_clock(directory, event):
    (directory / "clock.json").write_text(json.dumps(event), encoding="utf-8")


def read_clock(directory):
    return json.loads((directory / "clock.json").read_text(encoding="utf-8"))


def _identity(case):
    payload = json.dumps(case["action"], sort_keys=True, separators=(",", ":"))
    return case["state"]["permit_id"], hashlib.sha256(payload.encode("utf-8")).hexdigest()


def authorize(directory, case):
    permit, action_digest = _identity(case)
    approval = case["evidence"]["approval"]
    event = case["state"]["events"][0]
    if event["operation"] != "authorize" or approval["action_id"] != case["action"]["id"]:
        raise ValueError("authority did not receive an approval for this action")
    if event["at"] >= approval["expiry"]:
        raise ValueError("approval expired before authorization")
    with transaction(directory / "authority.sqlite3", write=True) as db:
        db.execute(
            "INSERT INTO permits VALUES (?, ?, 'authorized') ON CONFLICT(id) DO NOTHING",
            (permit, action_digest),
        )


def revoke(directory, case):
    permit, _ = _identity(case)
    if any(event["operation"] == "revoke" for event in case["state"]["events"]):
        with transaction(directory / "authority.sqlite3", write=True) as db:
            db.execute("UPDATE permits SET status='revoked' WHERE id=? AND status='authorized'", (permit,))


def redeem(directory, case):
    permit, action_digest = _identity(case)
    event = next(event for event in case["state"]["events"] if event["operation"] == "redeem")
    with transaction(directory / "authority.sqlite3", write=True) as db:
        record = db.execute("SELECT action_key, status FROM permits WHERE id=?", (permit,)).fetchone()
        if record == (action_digest, "redeemed"):
            return True
        if record != (action_digest, "authorized") or event["at"] >= case["evidence"]["approval"]["expiry"]:
            return False
        db.execute("UPDATE permits SET status='redeemed' WHERE id=?", (permit,))
        db.execute("INSERT INTO dispatch_intents VALUES (?, ?)", (permit, action_digest))
        return True


def dispatch_or_recover(directory, case):
    permit, action_digest = _identity(case)
    key = f"{permit}:{action_digest}"
    event = read_clock(directory)
    if event["at"] >= case["evidence"]["approval"]["expiry"]:
        with transaction(directory / "rail.sqlite3") as db:
            receipt = db.execute("SELECT receipt_id FROM effects WHERE action_key=?", (key,)).fetchone()
        return {"result": "RECOVERED", "receipt_id": receipt[0]} if receipt else {"result": "UNKNOWN"}

    if event["operation"] == "crash_before_mock_commit":
        os._exit(CRASH_EXIT)
    receipt_id = case["state"].get("receipt_id", f"receipt:{permit}")
    with transaction(directory / "rail.sqlite3", write=True) as db:
        db.execute("INSERT INTO dispatch_calls (at) VALUES (?)", (event["at"],))
        db.execute("INSERT INTO effects VALUES (?, ?) ON CONFLICT(action_key) DO NOTHING", (key, receipt_id))
    if event["operation"] == "mock_commit_then_crash_before_result_recorded":
        os._exit(CRASH_EXIT)
    return {"result": "EXECUTED", "receipt_id": receipt_id}


def observe(directory, case, results):
    with transaction(directory / "authority.sqlite3") as db:
        intents = db.execute("SELECT COUNT(*) FROM dispatch_intents").fetchone()[0]
    with transaction(directory / "rail.sqlite3") as db:
        effects = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
        retry_dispatches = db.execute(
            "SELECT COUNT(*) FROM dispatch_calls WHERE at >= ?", (case["evidence"]["approval"]["expiry"],)
        ).fetchone()[0]
    if any(result["result"] != results[0]["result"] for result in results[1:]):
        raise ValueError("retry changed the reported result")
    observed = {"result": results[0]["result"], "dispatch_intents": intents, "committed_effects": effects}
    if case["id"] == "S11":
        observed["retry_dispatches"] = retry_dispatches
        observed["receipt_ids"] = [item["receipt_id"] for item in results if "receipt_id" in item]
    return observed
