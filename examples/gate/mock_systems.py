"""Stand-ins for an ERP, a bank, a CI system and a cluster.

The gate runs this file as a command for every fact, effect and confirmation.
It reads the gate's request as JSON on standard input and prints one JSON
value. State lives in the JSON file named by the first argument, so each
invocation is a separate process, as a real integration would be.

Usage: python mock_systems.py STATE.json OPERATION
"""

import json
from pathlib import Path
import sys

INITIAL = {
    "invoices": {
        "INV-0142": {"vendor": "northstar", "amount_minor": 731250, "status": "open", "approver": "meera"},
        "INV-0999": {"vendor": "northstar", "amount_minor": 500, "status": "open", "approver": "meera"},
        "INV-0500": {"vendor": "northstar", "amount_minor": 600000, "status": "open", "approver": "meera"},
        "INV-0600": {"vendor": "northstar", "amount_minor": 700000, "status": "open", "approver": "ravi"},
        "INV-0700": {"vendor": "northstar", "amount_minor": 20000, "status": "open", "approver": "meera"},
        "INV-0800": {"vendor": "northstar", "status": "open", "approver": "meera"},
    },
    "vendors": {"northstar": {"approved": True}},
    "bank": {},
    "short_settlement": ["INV-0700"],
    "builds": {
        "sha256:aaa": {"tests": "passed", "author": "dev1", "approver": "lead1"},
        "sha256:bbb": {"tests": "failed", "author": "dev1", "approver": "lead1"},
        "sha256:ccc": {"tests": "passed", "author": "dev2", "approver": "dev2"},
        "sha256:ddd": {"tests": "passed", "author": "dev1", "approver": "lead1"},
        "sha256:eee": {"tests": "passed", "author": "dev1", "approver": "lead1"},
    },
    "freeze": False,
    "cluster": {},
    "stuck_rollout": ["sha256:ddd"],
}


def main() -> None:
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    state_path, operation = Path(sys.argv[1]), sys.argv[2]
    state = json.loads(state_path.read_text("utf-8")) if state_path.exists() else INITIAL
    request = json.load(sys.stdin)
    args, key = request["args"], request["key"]
    result = None

    if operation == "invoice":  # fact: what the ERP holds for this invoice
        result = state["invoices"].get(args["invoice_id"])
    elif operation == "vendor":  # fact: vendor master record
        result = state["vendors"].get(args["vendor"], {})
    elif operation == "pay":  # effect: the rail settles once per idempotency key
        if key not in state["bank"]:
            short = args["invoice_id"] in state["short_settlement"]
            state["bank"][key] = {
                "status": "settled",
                "vendor": args["vendor"],
                "amount_minor": args["amount_minor"] - int(short),
            }
    elif operation == "settlement":  # confirm: what the bank actually settled
        result = state["bank"].get(key)
    elif operation == "build":  # fact: what CI recorded for this artifact digest
        result = state["builds"].get(args["digest"])
    elif operation == "freeze":  # fact: change calendar
        result = {"active": state["freeze"]}
    elif operation == "deploy":  # effect
        if args["digest"] not in state["stuck_rollout"]:
            state["cluster"][args["env"]] = args["digest"]
    elif operation == "running":  # confirm: what the cluster is running
        result = {"digest": state["cluster"].get(args["env"])}
    elif operation == "set-freeze":  # test control, not called by the gate
        state["freeze"] = bool(args["active"])
    else:
        raise SystemExit(f"unknown operation {operation}")

    state_path.write_text(json.dumps(state), encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
