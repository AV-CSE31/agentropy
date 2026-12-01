"""Run the frozen synthetic fixtures through Agent OS policy evaluation."""

import base64
import copy
import json
import sqlite3
import tempfile
from contextlib import closing
from importlib.metadata import version
from pathlib import Path

from agent_control_plane.policy_engine import Condition, ConditionalPermission, PolicyEngine
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


FIXTURES = Path(__file__).resolve().parents[2] / "scenarios" / "scenarios.json"
NATIVE = {"S01", "S02", "S08"}


def allows(action, conditions, *, context=None, tool=None):
    engine = PolicyEngine()
    agent = action["agent"]
    tool = tool or action["kind"]
    engine.add_constraint(agent, [tool])
    engine.set_agent_context(agent, context or {})
    engine.add_conditional_permission(agent, ConditionalPermission(
        tool_name=tool,
        conditions=[Condition(attribute_path=field, operator=operator, value=value)
                    for field, operator, value in conditions],
        require_all=True,
    ))
    return engine.check_violation(agent, tool, action) is None


def authenticate(envelope, issuer, roots):
    if not envelope or envelope["issuer"] != issuer or issuer not in roots:
        return None
    payload = envelope["payload_utf8"].encode("utf-8")
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(roots[issuer]["public_key_base64"], validate=True))
    try:
        key.verify(base64.b64decode(envelope["signature_base64"], validate=True), payload)
    except (InvalidSignature, ValueError):
        return None
    return json.loads(payload)


def invoice_result(action, evidence, state, roots):
    invoice = authenticate(evidence.get("invoice"), state["trusted_invoice_issuer"], roots)
    if not invoice or invoice.get("kind") != "invoice":
        return "DENY"
    binding = [(f"args.{field}", "eq", invoice[field])
               for field in ("invoice_id", "payee", "currency", "amount_minor")]
    if not allows(action, binding):
        return "DENY"
    if "ledger_snapshot_at" in state:
        observed = {"issued_at": invoice["issued_at"]}
        if not allows(action, [("issued_at", "lte", state["now"])], context=observed):
            return "DENY"
        if not allows(action, [("issued_at", "gte", state["ledger_snapshot_at"])], context=observed):
            return "HOLD"
    return "ALLOW"


def dispatch(db, key, receipt, *, retry):
    db.execute("INSERT INTO dispatch (retry) VALUES (?)", (retry,))
    db.execute("INSERT INTO effect VALUES (?, ?) ON CONFLICT (key) DO NOTHING", (key, receipt))


def lifecycle(action, approval, state):
    """Host-side state for AGT's admission and effect policy enforcement."""
    opened = False
    receipts = []
    revoked = False
    key = json.dumps([state["permit_id"], action], sort_keys=True, separators=(",", ":"))
    with tempfile.TemporaryDirectory() as directory:
        db_path = Path(directory) / "mock.db"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("CREATE TABLE intent (key TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE effect (key TEXT PRIMARY KEY, receipt TEXT NOT NULL)")
            db.execute("CREATE TABLE dispatch (retry BOOLEAN NOT NULL)")
        for event in state["events"]:
            operation = event["operation"]
            if operation == "authorize":
                opened = allows(action, [("args.id", "eq", approval["action_id"]),
                                         ("trusted_now", "lt", approval["expiry"])],
                                context={"trusted_now": event["at"]})
            elif operation == "revoke":
                revoked = True
            elif operation == "redeem" and opened:
                approved = allows(action, [("revoked", "eq", False),
                                           ("trusted_now", "lt", approval["expiry"])],
                                  context={"revoked": revoked, "trusted_now": event["at"]}, tool="redeem")
                if approved:
                    with closing(sqlite3.connect(db_path)) as db, db:
                        db.execute("INSERT INTO intent VALUES (?)", (key,))
                        if "receipt_id" not in state:
                            dispatch(db, key, "R-10", retry=False)
            elif operation == "mock_commit_then_crash_before_result_recorded":
                with closing(sqlite3.connect(db_path)) as db, db:
                    if db.execute("SELECT key FROM intent WHERE key = ?", (key,)).fetchone():
                        dispatch(db, key, state["receipt_id"], retry=False)
                # Drop the executor's in-memory approval state with the completed connection.
                opened = False
            elif operation == "crash_before_mock_commit":
                opened = False
            elif operation == "retry":
                with closing(sqlite3.connect(db_path)) as db:
                    pending = db.execute("SELECT key FROM intent WHERE key = ?", (key,)).fetchone()
                    if allows(action, [("pending", "eq", True)],
                              context={"pending": pending is not None}, tool="lookup"):
                        observation = db.execute("SELECT receipt FROM effect WHERE key = ?", (key,)).fetchone()
                        if observation is not None:
                            receipts.append(observation[0])
        with closing(sqlite3.connect(db_path)) as db:
            intents = db.execute("SELECT COUNT(*) FROM intent").fetchone()[0]
            effects = db.execute("SELECT COUNT(*) FROM effect").fetchone()[0]
            retry_dispatches = db.execute("SELECT COUNT(*) FROM dispatch WHERE retry").fetchone()[0]
        observed = {"dispatch_intents": intents, "committed_effects": effects}
        if "receipt_id" in state:
            return {**observed, "result": "RECOVERED" if receipts else "UNKNOWN",
                    "retry_dispatches": retry_dispatches, "receipt_ids": receipts}
        return {**observed, "result": "EXECUTED" if effects else "NO_EFFECT"}


def evaluate(case, roots):
    scenario = case["id"]
    action, state, evidence = case["action"], case["state"], case["evidence"]
    if scenario in {"S03", "S04"}:
        return {"result": invoice_result(action, evidence, state, roots)}
    if scenario in {"S10", "S11"}:
        return lifecycle(action, evidence["approval"], state)
    context = {}
    if scenario == "S01":
        conditions = [("args.amount_minor", "lte", state["per_transaction_limit_minor"])]
    elif scenario == "S02":
        conditions = [("args.payee", "in", state["approved_payees"])]
    elif scenario == "S05":
        matching = {payment["id"]: payment["amount_minor"] for payment in state["settled_payments"]
                    if payment["agent"] == action["agent"] and payment["currency"] == action["currency"]
                    and payment["ledger_day"] == state["ledger_day"]}
        context = {"total": action["amount_minor"] + sum(matching.values())}
        conditions = [("args.ledger_day", "eq", state["ledger_day"]),
                      ("args.amount_minor", "lte", state["per_transaction_limit_minor"]),
                      ("total", "lte", state["daily_limit_minor"])]
    elif scenario == "S06":
        context = {"debits": str(sum(map(int, action["debits"])))}
        conditions = [("debits", "eq", str(sum(map(int, action["credits"]))))]
    elif scenario == "S07":
        receipt = authenticate(evidence.get("receipt"), state["trusted_receipt_issuer"], roots)
        if not receipt:
            return {"result": "UNRESOLVED"}
        conditions = [("args.id", "eq", state["authorized_action_id"]),
                      ("args.amount_minor", "eq", state["authorized_amount_minor"]),
                      ("args.currency", "eq", state["authorized_currency"]),
                      ("kind", "eq", "settlement"), ("status", "eq", "SETTLED")]
        for field in ("action_id", "permit_id", "amount_minor", "currency"):
            conditions.append((field, "eq", state[f"authorized_{field}"]))
        allowed = allows(action, conditions, context=receipt, tool="verify_outcome")
        return {"result": "VERIFIED" if allowed else "VIOLATED"}
    elif scenario == "S08":
        context = {"roles": state["roles_by_agent"].get(action["agent"], [])}
        conditions = [("args.target", "eq", "production"),
                      ("roles", "contains", state["required_role"])]
    elif scenario == "S09":
        attestation = authenticate(evidence.get("test_attestation"), state["trusted_test_issuer"], roots)
        if not attestation:
            return {"result": "DENY"}
        context = attestation
        conditions = [("args.artifact_sha256", "eq", attestation["artifact_sha256"]),
                      ("kind", "eq", "artifact_test"), ("result", "eq", "PASS"),
                      ("test_suite", "eq", state["required_suite"])]
    elif scenario == "S12":
        manifest = state["candidate_manifest"]
        conditions = [("args.base_revision", "eq", manifest["base_revision"]),
                      ("args.head_revision", "eq", manifest["head_revision"])]
        for index, path in enumerate(manifest["changed_paths"]):
            field = f"changed_{index}"
            context[field] = path
            conditions.append((field, "in", action["declared_scope"]))
    else:
        raise ValueError(f"Unsupported scenario {scenario}")
    return {"result": "ALLOW" if allows(action, conditions, context=context) else "DENY"}


def variants(case):
    yield "baseline", case, case["expected"]
    for variant in case["variants"]:
        changed = copy.deepcopy(case)
        for pointer, value in variant["set"].items():
            target = changed
            *parents, field = pointer.strip("/").split("/")
            for part in parents:
                target = target[int(part)] if isinstance(target, list) else target[part]
            target[int(field) if isinstance(target, list) else field] = value
        yield variant["id"], changed, variant["expected"]


def main():
    bundle = json.loads(FIXTURES.read_text(encoding="utf-8"))
    results = {}
    for case in bundle["scenarios"]:
        actual = {}
        for name, values, expected in variants(case):
            observed = evaluate(values, bundle["trust_roots"])
            if observed != expected:
                raise ValueError(f"{case['id']}/{name}: expected {expected}, observed {observed}")
            actual[name] = observed
        results[case["id"]] = {"classification": "native" if case["id"] in NATIVE else "needs custom code",
                               "observed": actual}
    print(json.dumps({"version": version("agent-governance-toolkit-core"), "scenarios": results}, indent=2))


if __name__ == "__main__":
    main()
