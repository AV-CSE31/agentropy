"""Exercise the real CLI with independent processes and a durable SQLite mock rail.

Run from the repository root with `python tests/gate_process_acceptance.py BINARY`.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import time


SCRIPT = Path(__file__).resolve()
POLICY = """
package gate
import rego.v1
pre := {"required": ["quota", "permitted"], "passed": passed, "hold": []}
passed contains "quota" if input.ledger.used < 5
passed contains "permitted" if not input.args.blocked
post := {"required": ["applied"], "passed": confirmed}
confirmed contains "applied" if input.observed.applied == true
"""


def rail(directory):
    return closing(sqlite3.connect(directory / "rail.sqlite", timeout=15))


def wait_until(predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("Timed out waiting for the mock rail")
        time.sleep(0.025)


def mock_command(directory, operation):
    request = json.load(sys.stdin.buffer)
    args = request["args"]
    tool, business_key = request["tool"], args["id"]
    key = request["execution_key"]
    if operation == "confirm":
        with rail(directory) as db:
            row = db.execute("SELECT verified FROM effects WHERE tool=? AND key=?", (tool, key)).fetchone()
        print(json.dumps({"applied": row == (1,)}))
        return

    if args.get("pause"):
        (directory / "started").touch()
        wait_until((directory / "resume").exists, timeout=30)
    with rail(directory) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO attempts VALUES (?, ?)", (tool, business_key))
        attempts = db.execute("SELECT count(*) FROM attempts WHERE tool=? AND id=?",
                              (tool, business_key)).fetchone()[0]
        rejected = args.get("reject_first") and attempts == 1
        if not rejected:
            verified = not (args.get("violate_first") and attempts == 1)
            db.execute("INSERT OR IGNORE INTO effects VALUES (?, ?, ?)", (tool, key, verified))
        db.commit()
    if rejected:
        print(json.dumps({"outcome": "no_effect", "reason": "synthetic_rollback"}))


def cli(binary, command, payload, config=None):
    argv = [str(binary), command]
    if config is not None:
        argv += ["--config", str(config)]
    result = subprocess.run(argv, input=json.dumps(payload), capture_output=True,
                            encoding="utf-8", timeout=45)
    if result.returncode:
        raise RuntimeError(f"{command} failed ({result.returncode}): {result.stdout}{result.stderr}")
    return json.loads(result.stdout)


def request(tool, key, **args):
    return {"tool": tool, "principal": "test-agent", "args": {"id": key, **args}}


def concurrent_calls(call, inputs):
    barrier = Barrier(len(inputs))

    def run(value):
        barrier.wait(timeout=15)
        return call(value)

    with ThreadPoolExecutor(max_workers=len(inputs)) as executor:
        return list(executor.map(run, inputs))


def counts(directory, tool):
    with rail(directory) as db:
        return {
            table: db.execute(f"SELECT count(*) FROM {table} WHERE tool=?", (tool,)).fetchone()[0]
            for table in ("attempts", "effects")
        }


def configuration(binary, directory):
    with rail(directory) as db:
        db.executescript("""
        CREATE TABLE attempts (tool TEXT NOT NULL, id TEXT NOT NULL);
        CREATE TABLE effects (tool TEXT NOT NULL, key TEXT NOT NULL, verified INTEGER NOT NULL,
                              PRIMARY KEY (tool, key));
        """)
    (directory / "mock.rego").write_text(POLICY, encoding="utf-8")
    common = {
        "policy": "mock.rego",
        "key": [["id"]],
        "effect": {"command": [sys.executable, str(SCRIPT), "mock", str(directory), "effect"],
                   "timeout_ms": 35_000},
        "confirm": {"command": [sys.executable, str(SCRIPT), "mock", str(directory), "confirm"]},
    }
    return {
        "database": "gate.sqlite",
        "receipt_signer": cli(binary, "keygen", {"id": "mock-gate"}),
        "bindings": [
            {"tool": "duplicate", **common},
            {"tool": "quota", **common},
            {"tool": "recover", **common},
            {"tool": "window", "key_lifecycle": {"mode": "once_per_window", "seconds": 4}, **common},
            {"tool": "retry", "key_lifecycle": {"mode": "retry_failed"}, **common},
            {"tool": "shadow", **common},
        ],
    }


def test_processes(binary, directory):
    config = directory / "gate.json"
    data = configuration(binary, directory)
    config.write_text(json.dumps(data), encoding="utf-8")

    def call(payload):
        return cli(binary, "gate", payload, config)

    duplicate = request("duplicate", "same")
    results = concurrent_calls(call, [duplicate] * 16)
    assert {result["status"] for result in results} <= {"VERIFIED", "UNKNOWN"}, results
    repeated = call(duplicate)
    assert repeated["status"] == "VERIFIED" and repeated["replayed"], repeated
    assert counts(directory, "duplicate") == {"attempts": 1, "effects": 1}
    print("16 gate processes, one key: one effect invocation and one committed effect")

    results = concurrent_calls(call, [request("quota", f"item-{index}") for index in range(16)])
    statuses = [result["status"] for result in results]
    assert statuses.count("VERIFIED") == 5 and statuses.count("DENIED") == 11, results
    assert counts(directory, "quota") == {"attempts": 5, "effects": 5}
    print("16 gate processes, 16 keys: five effects committed under the quota of five")

    recovery = request("recover", "crash", pause=True)
    process = subprocess.Popen([str(binary), "gate", "--config", str(config)],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        process.stdin.write(json.dumps(recovery).encode("utf-8"))
        process.stdin.close()
        wait_until((directory / "started").exists)
        process.kill()
        process.wait(timeout=10)
    finally:
        (directory / "resume").touch()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
    wait_until(lambda: counts(directory, "recover")["effects"] == 1)
    recovered = call(recovery)
    assert recovered["status"] == "VERIFIED" and recovered["replayed"], recovered
    assert counts(directory, "recover") == {"attempts": 1, "effects": 1}
    print("Gate killed during a paused effect: retry recovered the committed effect")

    windowed = request("window", "same")
    assert call(windowed)["status"] == "VERIFIED"
    assert call(windowed)["replayed"]
    time.sleep(4.1)
    reopened = call(windowed)
    assert reopened["status"] == "VERIFIED" and not reopened["replayed"], reopened
    assert counts(directory, "window") == {"attempts": 2, "effects": 2}
    print("Windowed action: replayed within the window and reapplied after expiry")

    rejected = request("retry", "rejected", reject_first=True)
    violated = request("retry", "violated", violate_first=True)
    assert call(rejected)["status"] == "REJECTED"
    assert call(rejected)["status"] == "VERIFIED"
    assert call(violated)["status"] == "VIOLATED"
    assert call(violated)["status"] == "VERIFIED"
    assert counts(directory, "retry") == {"attempts": 4, "effects": 3}
    print("Rejected and violated actions: both were retried")

    data["shadow"] = True
    config.write_text(json.dumps(data), encoding="utf-8")
    denied = call(request("shadow", "blocked", blocked=True))
    allowed = call(request("shadow", "allowed"))
    assert (denied["status"], denied["decision"]) == ("SHADOW", "DENIED"), denied
    assert (allowed["status"], allowed["decision"]) == ("SHADOW", "ALLOWED"), allowed
    assert counts(directory, "shadow") == {"attempts": 0, "effects": 0}
    log = cli(binary, "gate-decision-log", {"after": 0, "limit": 50}, config)
    shadow = [entry["decision"]["status"] for entry in log["decisions"]
              if entry["decision"]["mode"] == "shadow"]
    assert shadow == ["DENIED", "ALLOWED"], log
    print("Shadow mode: would-deny and would-allow decisions recorded without effects")


def test_legacy_migration(binary, directory):
    directory.mkdir()
    config = directory / "gate.json"
    config.write_text(json.dumps(configuration(binary, directory)), encoding="utf-8")
    action = request("recover", "pre-upgrade")
    key = '["pre-upgrade"]'
    now = int(time.time())

    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

    digest = hashlib.sha256(b"agentropy.v1/gate-args\0" + canonical(action["args"])).hexdigest()
    decision = {
        "args_digest": digest, "principal": action["principal"], "facts": {}, "unavailable": {},
        "required": ["quota", "permitted"], "passed": ["quota", "permitted"],
        "ledger": {"used": 0, "count": 0}, "approved_by": None, "decided_at": now,
    }
    with closing(sqlite3.connect(directory / "gate.sqlite")) as db, db:
        db.execute("""
            CREATE TABLE gate_actions (
                tool TEXT NOT NULL, key TEXT NOT NULL, args_digest TEXT NOT NULL,
                principal TEXT NOT NULL, scope TEXT NOT NULL,
                amount INTEGER NOT NULL CHECK (amount >= 0), created_at INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('pending', 'unknown', 'verified', 'violated', 'released')
                ), request BLOB NOT NULL, decision BLOB NOT NULL, result BLOB,
                PRIMARY KEY (tool, key)
            )
        """)
        db.execute("INSERT INTO gate_actions VALUES (?, ?, ?, ?, '[]', 1, ?, 'pending', ?, ?, NULL)",
                   (action["tool"], key, digest, action["principal"], now,
                    canonical({**action, "key": key}), canonical(decision)))
    with rail(directory) as db, db:
        db.execute("INSERT INTO attempts VALUES (?, ?)", (action["tool"], action["args"]["id"]))
        db.execute("INSERT INTO effects VALUES (?, ?, 1)", (action["tool"], key))

    recovered = cli(binary, "gate", action, config)
    assert recovered["status"] == "VERIFIED" and recovered["replayed"], recovered
    replayed = cli(binary, "gate", action, config)
    assert replayed["receipt"] == recovered["receipt"], replayed
    assert counts(directory, action["tool"]) == {"attempts": 1, "effects": 1}
    print("Legacy SQLite ledger: migrated and recovered a pending M1 action by its original key")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "mock":
        mock_command(Path(sys.argv[2]), sys.argv[3])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    runtime = SCRIPT.parents[1] / "target"
    runtime.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=runtime, prefix="gate-process-") as temp:
        binary, directory = args.binary.resolve(), Path(temp)
        test_processes(binary, directory)
        test_legacy_migration(binary, directory / "legacy")


if __name__ == "__main__":
    main()
