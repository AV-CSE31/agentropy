"""P02.4 checks of exact-action binding, offline trust, and single use."""

import base64
import copy
import hashlib
import json
import unittest

from biscuit_auth import AuthorizationError, AuthorizerBuilder, Biscuit, BiscuitBuilder
from biscuit_auth import BiscuitValidationError, KeyPair
from securesystemslib.dsse import Envelope
from securesystemslib.exceptions import VerificationError
from securesystemslib.signer import CryptoSigner


ACTION = b'{"id":"synthetic-action","amount_minor":12500}'
CHANGED = b'{"id":"synthetic-action","amount_minor":12501}'
PERMIT = "application/vnd.agentropy.comparison.permit+json"
RECEIPT = "application/vnd.agentropy.comparison.receipt+json"


def action_digest(payload):
    return hashlib.sha256(payload).hexdigest()


def seal(signer, domain, payload):
    # Produce a standard DSSE envelope independently of Envelope.sign().
    payload_type = domain.encode("utf-8")
    protected = b" ".join((b"DSSEv1", str(len(payload_type)).encode("ascii"), payload_type,
                           str(len(payload)).encode("ascii"), payload))
    signature = signer.sign(protected)
    return {
        "payloadType": domain,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": signature.keyid,
                        "sig": base64.b64encode(bytes.fromhex(signature.signature)).decode("ascii")}],
    }


def dsse_contents(raw, domain, public_key, action):
    envelope = Envelope.from_dict(copy.deepcopy(raw))
    envelope.verify([public_key], threshold=1)
    contents = json.loads(envelope.payload)
    if envelope.payload_type != domain or contents["action_sha256"] != action_digest(action):
        raise ValueError("DSSE envelope purpose or action binding mismatch")
    return contents


def biscuit_authorize(serialized, public_key, action):
    token = Biscuit.from_base64(serialized, public_key)
    authorizer = AuthorizerBuilder(
        "presented_action({digest}); allow if true;", {"digest": action_digest(action)}
    ).build(token)
    return authorizer.authorize()


class Formats(unittest.TestCase):
    def test_dsse_permit_and_receipt_bind_signed_payload_to_purpose_and_exact_action(self):
        issuer = CryptoSigner.generate_ed25519()
        foreign_issuer = CryptoSigner.generate_ed25519()
        for domain in (PERMIT, RECEIPT):
            with self.subTest(domain=domain):
                payload = json.dumps({"permit_id": "P-1", "action_sha256": action_digest(ACTION)}).encode()
                if domain == RECEIPT:
                    payload = json.dumps({"permit_id": "P-1", "action_sha256": action_digest(ACTION),
                                          "settled_minor": 12500}).encode()
                raw = seal(issuer, domain, payload)
                self.assertEqual(dsse_contents(raw, domain, issuer.public_key, ACTION), json.loads(payload))
                with self.assertRaises(ValueError):
                    dsse_contents(raw, domain, issuer.public_key, CHANGED)
                with self.assertRaises(VerificationError):
                    dsse_contents(raw, domain, foreign_issuer.public_key, ACTION)
                with self.assertRaises(VerificationError):
                    dsse_contents({**raw, "payloadType": "other"}, domain, issuer.public_key, ACTION)
                changed_bytes = base64.b64encode(payload + b" ").decode("ascii")
                with self.assertRaises(VerificationError):
                    dsse_contents({**raw, "payload": changed_bytes}, domain, issuer.public_key, ACTION)

    def test_dsse_verifies_the_same_permit_twice_without_redemption_state(self):
        issuer = CryptoSigner.generate_ed25519()
        payload = json.dumps({"permit_id": "P-1", "action_sha256": action_digest(ACTION)}).encode()
        raw = seal(issuer, PERMIT, payload)
        first = dsse_contents(raw, PERMIT, issuer.public_key, ACTION)
        second = dsse_contents(raw, PERMIT, issuer.public_key, ACTION)
        self.assertEqual(first, second)

    def test_biscuit_offline_verifier_checks_issuer_and_exact_action(self):
        keypair = KeyPair()
        token = BiscuitBuilder(
            'permit_id("P-1"); check if presented_action({digest});',
            {"digest": action_digest(ACTION)},
        ).build(keypair.private_key).to_base64()
        self.assertEqual(biscuit_authorize(token, keypair.public_key, ACTION), 0)
        with self.assertRaises(AuthorizationError):
            biscuit_authorize(token, keypair.public_key, CHANGED)
        with self.assertRaises(BiscuitValidationError):
            biscuit_authorize(token, KeyPair().public_key, ACTION)
        self.assertEqual(biscuit_authorize(token, keypair.public_key, ACTION), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
