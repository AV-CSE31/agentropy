"""Run Agentropy's frozen scenarios through the OPA CLI."""

import argparse
import base64
import copy
import json
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


DIRECTORY = Path(__file__).resolve().parent
FIXTURES = DIRECTORY.parents[1] / "scenarios" / "scenarios.json"
POLICY = DIRECTORY / "policy.rego"
IMPLEMENTATION_MODES = {
    "S01": "native", "S02": "native", "S03": "needs custom code",
    "S04": "needs custom code", "S05": "native", "S06": "native",
    "S07": "needs custom code", "S08": "native", "S09": "needs custom code",
    "S10": "needs custom code", "S11": "needs custom code", "S12": "native",
}


def opa_eval(binary, rule, facts):
    run = subprocess.run(
        [binary, "eval", "--fail", "--strict-builtin-errors", "--stdin-input",
         "--data", str(POLICY), "data.agentropy.comparison." + rule],
        input=json.dumps(facts), text=True, encoding="utf-8", capture_output=True,
        check=False,
    )
    if run.returncode:
        raise RuntimeError(f"OPA {rule} failed: {run.stderr.strip() or run.stdout.strip()}")
    return json.loads(run.stdout)["result"][0]["expressions"][0]["value"]


def authenticated_claims(evidence, trust_roots):
    verified = {}
    for name, envelope in evidence.items():
        try:
            issuer = envelope["issuer"]
            root = trust_roots[issuer]
            if root["algorithm"] != "Ed25519":
                continue
            key = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(root["public_key_base64"], validate=True)
            )
            payload = envelope["payload_utf8"].encode("utf-8")
            key.verify(base64.b64decode(envelope["signature_base64"], validate=True), payload)
            claims = json.loads(payload)
        except (InvalidSignature, KeyError, TypeError, ValueError):
            continue
        verified[name] = {"issuer": issuer, "claims": claims}
    return verified


def case_inputs(scenario):
    baseline = {key: scenario[key] for key in ("id", "action", "evidence", "state")}
    yield "baseline", baseline, scenario["expected"]
    for variant in scenario["variants"]:
        modified = copy.deepcopy(baseline)
        for path, value in variant["set"].items():
            *parents, leaf = path.lstrip("/").split("/")
            target = modified
            for part in parents:
                target = target[int(part) if isinstance(target, list) else part]
            target[int(leaf) if isinstance(target, list) else leaf] = value
        yield variant["id"], modified, variant["expected"]


def permit_facts(store, facts, operation, now):
    permit_id = facts["state"]["permit_id"]
    action_id = facts["action"]["id"]
    row = store.execute(
        "SELECT action_id, status, expiry FROM permit WHERE id = ?", (permit_id,)
    ).fetchone()
    intent = store.execute("SELECT 1 FROM intent WHERE permit_id = ?", (permit_id,)).fetchone()
    return {
        "operation": operation,
        "now": now,
        "action_id": action_id,
        "approval": facts["evidence"]["approval"],
        "permit": dict(row) if row else None,
        "recorded_intent": intent is not None,
    }


def mock_dispatch(rail_path, permit_id, action_id, receipt_id, source):
    with closing(sqlite3.connect(rail_path)) as rail, rail:
        rail.execute("INSERT INTO dispatch_attempt VALUES (?)", (source,))
        rail.execute(
            "INSERT INTO effect VALUES (?, ?, ?) ON CONFLICT (permit_id) DO NOTHING",
            (permit_id, action_id, receipt_id),
        )


def run_lifecycle(binary, facts, working_directory):
    store_path = working_directory / "executor.sqlite"
    rail_path = working_directory / "rail.sqlite"
    with closing(sqlite3.connect(store_path)) as store:
        store.executescript("""
            CREATE TABLE permit(id TEXT PRIMARY KEY, action_id TEXT, status TEXT, expiry INTEGER);
            CREATE TABLE intent(permit_id TEXT PRIMARY KEY);
        """)
    with closing(sqlite3.connect(rail_path)) as rail:
        rail.executescript("""
            CREATE TABLE dispatch_attempt(source TEXT);
            CREATE TABLE effect(permit_id TEXT PRIMARY KEY, action_id TEXT, receipt_id TEXT);
        """)

    state = facts["state"]
    permit_id = state["permit_id"]
    action_id = facts["action"]["id"]
    receipt_id = state.get("receipt_id", f"receipt-{permit_id}")
    receipts = []
    for event in state["events"]:
        operation = event["operation"]
        if operation == "crash_before_mock_commit":
            continue
        if operation == "mock_commit_then_crash_before_result_recorded":
            operation = "dispatch"
        with closing(sqlite3.connect(store_path)) as store, store:
            store.row_factory = sqlite3.Row
            store.execute("BEGIN IMMEDIATE")
            request = permit_facts(store, facts, operation, event["at"])
            transition = opa_eval(binary, "transition", request)
            if transition == "ISSUE":
                store.execute("INSERT INTO permit VALUES (?, ?, 'ISSUED', ?)",
                              (permit_id, action_id, request["approval"]["expiry"]))
            elif transition == "REVOKE":
                store.execute("UPDATE permit SET status = 'REVOKED' WHERE id = ?", (permit_id,))
            elif transition == "REDEEM_AND_ENQUEUE":
                store.execute("UPDATE permit SET status = 'REDEEMED' WHERE id = ?", (permit_id,))
                store.execute("INSERT INTO intent VALUES (?)", (permit_id,))
        if transition == "DISPATCH" or (
            transition == "REDEEM_AND_ENQUEUE" and facts["id"] == "S10"
        ):
            mock_dispatch(rail_path, permit_id, action_id, receipt_id, operation)
        elif transition == "LOOKUP":
            with closing(sqlite3.connect(rail_path)) as rail:
                result = rail.execute(
                    "SELECT receipt_id FROM effect WHERE permit_id = ? AND action_id = ?",
                    (permit_id, action_id),
                ).fetchone()
            if result is not None:
                receipts.append(result[0])

    with closing(sqlite3.connect(store_path)) as store:
        intents = store.execute("SELECT count(*) FROM intent").fetchone()[0]
    with closing(sqlite3.connect(rail_path)) as rail:
        effects = rail.execute("SELECT count(*) FROM effect").fetchone()[0]
        retry_dispatches = rail.execute(
            "SELECT count(*) FROM dispatch_attempt WHERE source = 'retry'"
        ).fetchone()[0]
    if facts["id"] == "S10":
        return {"result": "EXECUTED" if effects else "NO_EFFECT",
                "dispatch_intents": intents, "committed_effects": effects}
    return {"result": "RECOVERED" if receipts else "UNKNOWN", "dispatch_intents": intents,
            "committed_effects": effects, "retry_dispatches": retry_dispatches,
            "receipt_ids": receipts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opa", default="opa", help="OPA executable path")
    parser.add_argument("--scenario", choices=IMPLEMENTATION_MODES, help="run a single scenario")
    args = parser.parse_args()
    tool = subprocess.run([args.opa, "version"], text=True, encoding="utf-8",
                          capture_output=True, check=True).stdout.strip()
    subprocess.run([args.opa, "check", "--strict", str(POLICY)], check=True)
    print(tool)
    fixture_data = json.loads(FIXTURES.read_text(encoding="utf-8"))
    passed = total = 0
    for scenario in fixture_data["scenarios"]:
        scenario_id = scenario["id"]
        if args.scenario and args.scenario != scenario_id:
            continue
        observations = []
        for case_name, facts, expected in case_inputs(scenario):
            if scenario_id in {"S10", "S11"}:
                with tempfile.TemporaryDirectory(prefix="agentropy-opa-") as directory:
                    actual = run_lifecycle(args.opa, facts, Path(directory))
            else:
                facts["verified"] = authenticated_claims(facts["evidence"], fixture_data["trust_roots"])
                actual = {"result": opa_eval(args.opa, "decision", facts)}
            total += 1
            passed += actual == expected
            observations.append({"scenario": scenario_id, "case": case_name,
                                 "observed": actual, "expected": expected})
        classification = None
        if all(case["observed"] == case["expected"] for case in observations):
            classification = IMPLEMENTATION_MODES[scenario_id]
        for case in observations:
            print(json.dumps({**case, "classification": classification}))
    print(f"{passed}/{total} fixture cases passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
