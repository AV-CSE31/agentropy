"""Run one generic gate against two unrelated domains using the Python SDK.

The gate fetches the facts, decides with the Rego policy beside this file,
claims a business key, runs the effect once and confirms the result. Nothing
in the gate knows about invoices or deployments: each domain is one binding
in the configuration built below.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from agentropy import Agentropy, AgentropyError

HERE = Path(__file__).resolve().parent


def configuration(directory: Path, signer: dict, approver: dict) -> dict:
    def system(operation: str) -> dict:
        command = [sys.executable, str(HERE / "mock_systems.py"), str(directory / "state.json")]
        return {"command": [*command, operation], "timeout_ms": 20000}

    return {
        "database": "gate.sqlite",
        "receipt_signer": signer,
        "bindings": [
            {
                "tool": "pay_invoice",
                "policy": str(HERE / "pay_invoice.rego"),
                "facts": {"invoice": system("invoice"), "vendor": system("vendor")},
                "key": [["invoice_id"]],
                "quota": {"amount": ["amount_minor"], "window_seconds": 86400},
                "effect": system("pay"),
                "confirm": system("settlement"),
                "approver_keys": {approver["id"]: approver["public_key"]},
            },
            {
                "tool": "deploy",
                "policy": str(HERE / "deploy.rego"),
                "facts": {"build": system("build"), "freeze": system("freeze")},
                "key": [["env"], ["digest"]],
                "quota": {"scope": [["env"]], "window_seconds": 86400},
                "effect": system("deploy"),
                "confirm": system("running"),
            },
        ],
    }


def demo(client: Agentropy) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    signer = client.generate_key("gate-receipts")
    approver = client.generate_key("meera")
    with TemporaryDirectory(prefix="agentropy-gate-") as temporary:
        directory = Path(temporary)
        config = directory / "gate.json"
        configured = configuration(directory, signer, approver)
        config.write_text(json.dumps(configured), encoding="utf-8")

        def expect(note: str, result: dict, status: str, checks: list[str] | None = None) -> dict:
            if result["status"] != status or (checks is not None and result["checks"] != checks):
                raise RuntimeError(f"{note}: expected {status} {checks}, got {result}")
            rows.append((note, status, ", ".join(result["checks"])))
            return result

        def pay(who: str, invoice: str, amount: int) -> dict:
            args = {"invoice_id": invoice, "vendor": "northstar", "amount_minor": amount}
            return client.gate_call(config=config, tool="pay_invoice", principal=who, args=args)

        def ship(digest: str) -> dict:
            args = {"env": "prod", "digest": digest}
            return client.gate_call(config=config, tool="deploy", principal="agent", args=args)

        def approve(tool: str, held: dict) -> None:
            key = held["key"]
            signed = client.gate_sign_approval(
                signer=approver, tool=tool, key=key, challenge=held["challenge"]
            )
            if not client.gate_approve(config=config, tool=tool, key=key, approval=signed):
                raise RuntimeError(f"nothing was waiting for approval under {key}")

        def freeze(active: bool) -> None:
            request = {"args": {"active": active}, "key": ""}
            command = configured["bindings"][1]["facts"]["freeze"]["command"]
            subprocess.run([*command[:-1], "set-freeze"], input=json.dumps(request),
                           text=True, check=True, capture_output=True)

        rows.append(("accounts payable", "", ""))
        expect("inflated amount", pay("agent", "INV-0142", 741250), "DENIED", ["amount-matches-invoice"])
        held = expect("correct amount, over 5,000.00", pay("agent", "INV-0142", 731250), "HELD")
        approve("pay_invoice", held)
        paid = expect("same call after a human approved", pay("agent", "INV-0142", 731250), "VERIFIED")
        again = expect("same invoice again", pay("agent", "INV-0142", 731250), "VERIFIED")
        if not again["replayed"] or again["receipt"] != paid["receipt"]:
            raise RuntimeError("a repeated payment must return the first receipt")
        expect("a different valid invoice", pay("agent", "INV-0999", 500), "VERIFIED")
        expect("requester is the invoice approver", pay("ravi", "INV-0600", 700000), "DENIED",
               ["requester-is-not-approver"])
        approve("pay_invoice", expect("second large invoice", pay("agent", "INV-0500", 600000), "HELD"))
        expect("second large invoice, approved", pay("agent", "INV-0500", 600000), "VERIFIED")
        expect("third large invoice passes the daily budget", pay("agent", "INV-0600", 700000), "DENIED",
               ["within-daily-budget"])
        expect("invoice not in the ERP", pay("agent", "INV-4040", 100), "DENIED")
        expect("ERP record has no amount", pay("agent", "INV-0800", 400000), "DENIED",
               ["amount-matches-invoice"])
        expect("bank settles one unit short", pay("agent", "INV-0700", 20000), "VIOLATED",
               ["settled-amount-matches"])

        rows.append(("deployments", "", ""))
        expect("digest CI never recorded", ship("sha256:zzz"), "DENIED")
        expect("tests failed", ship("sha256:bbb"), "DENIED", ["tests-passed"])
        expect("author approved own change", ship("sha256:ccc"), "DENIED", ["reviewed-by-someone-else"])
        expect("tested and reviewed", ship("sha256:aaa"), "VERIFIED")
        if not expect("same digest again", ship("sha256:aaa"), "VERIFIED")["replayed"]:
            raise RuntimeError("a repeated deployment must return the first result")
        freeze(True)
        expect("during a change freeze", ship("sha256:eee"), "HELD", ["change-freeze"])
        freeze(False)
        expect("rollout sticks on the old digest", ship("sha256:ddd"), "VIOLATED", ["running-digest-matches"])
        expect("third production deploy today", ship("sha256:eee"), "DENIED", ["under-two-deploys-today"])

        # Anyone holding the public key can check a receipt without the gate.
        record = client.gate_verify(
            receipt=paid["receipt"],
            receipt_keys={signer["id"]: signer["public_key"]},
            tool="pay_invoice",
            args={"invoice_id": "INV-0142", "vendor": "northstar", "amount_minor": 731250},
        )
        if record["verdict"] != "VERIFIED" or record["observed"]["amount_minor"] != 731250:
            raise RuntimeError("the payment receipt must verify offline")
        payments = len(json.loads((directory / "state.json").read_text("utf-8"))["bank"])
        if payments != 4:
            raise RuntimeError(f"expected four settlements, found {payments}")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Path to the standalone Agentropy executable")
    arguments = parser.parse_args()
    try:
        rows = demo(Agentropy(arguments.binary))
    except AgentropyError as error:
        parser.exit(1, f"{error.code}: {error}\n")
    for note, status, checks in rows:
        print(f"  {note:44s} {status:9s} {checks}" if status else note)
    print("Offline receipt check passed. Four settlements for four paid invoices.")


if __name__ == "__main__":
    main()
