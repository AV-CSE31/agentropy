"""Approve and settle a realistic vendor invoice using the Python SDK and a mock rail."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from agentropy import Agentropy, AgentropyError


FIXTURE = Path(__file__).with_name("invoice-payment.json")


def demo(client: Agentropy) -> dict[str, Any]:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    action = fixture["action"]
    snapshot = fixture["snapshot"]
    approver = client.generate_key("finance-approval")
    receipt_signer = client.generate_key("mock-payment-rail")
    invoice_signer = client.generate_key("accounts-payable")
    trust = {
        "permit_keys": {approver["id"]: approver["public_key"]},
        "receipt_keys": {receipt_signer["id"]: receipt_signer["public_key"]},
        "evidence_keys": {invoice_signer["id"]: invoice_signer["public_key"]},
    }

    with TemporaryDirectory(prefix="agentropy-invoice-") as temporary:
        directory = Path(temporary)
        config = directory / "executor.json"
        config.write_text(
            json.dumps(
                {
                    "audience": "invoice-executor",
                    "authority": approver,
                    "receipt_signer": receipt_signer,
                    "evidence_keys": trust["evidence_keys"],
                    "snapshot": snapshot,
                    "database": str(directory / "payments.sqlite"),
                    "mock_outcome": fixture["mock_outcome"],
                }
            ),
            encoding="utf-8",
        )

        def invoice_evidence(proposal):
            return client.sign_evidence(
                signer=invoice_signer,
                action=proposal,
                snapshot=snapshot,
                name="invoice",
                claims=fixture["invoice_claims"],
            )

        # The issuer attests to the original invoice even when a proposed amount is higher.
        higher_amount = action["params"]["amount_minor"] + 10_000
        wrong_action = {
            **action,
            "id": action["id"] + "-wrong-amount",
            "params": {**action["params"], "amount_minor": higher_amount},
        }
        denied = client.authorize(
            config=config, action=wrong_action, evidence=[invoice_evidence(wrong_action)]
        )
        if denied["decision"]["verdict"] != "DENY" or denied["permit"] is not None:
            raise RuntimeError("An amount that differs from the signed invoice must be denied")

        evidence = [invoice_evidence(action)]
        authorized = client.authorize(config=config, action=action, evidence=evidence)
        permit = authorized["permit"]
        if authorized["decision"]["verdict"] != "ALLOW" or permit is None:
            raise RuntimeError("A valid invoice must produce an execution permit")

        execution = client.execute(config=config, action=action, permit=permit)
        receipt = execution["receipt"]
        if execution["status"] != "COMPLETED" or receipt is None:
            raise RuntimeError("The mock rail should return a signed settlement receipt")
        if client.execute(config=config, action=action, permit=permit) != execution:
            raise RuntimeError("Presenting the same permit must return the original receipt")

    verified = client.verify(
        action=action,
        snapshot=snapshot,
        evidence=evidence,
        permit=permit,
        receipt=receipt,
        trust=trust,
    )
    if verified["verdict"] != "VERIFIED":
        raise RuntimeError("The settlement receipt must verify using public keys")

    return {
        "invoice": action["params"]["invoice_id"],
        "vendor": action["params"]["vendor_id"],
        "currency": action["params"]["currency"],
        "amount_minor": action["params"]["amount_minor"],
        "altered_amount": denied["decision"]["verdict"],
        "authorization": authorized["decision"]["verdict"],
        "execution": execution["status"],
        "recovered_original_receipt": True,
        "offline_verification": verified["verdict"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Path to the standalone Agentropy executable")
    arguments = parser.parse_args()
    try:
        result = demo(Agentropy(arguments.binary))
    except AgentropyError as error:
        parser.exit(1, f"{error.code}: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
