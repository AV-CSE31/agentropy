"""Validate standalone protocol vectors against independent Python oracles."""

import base64
import hashlib
import json
from pathlib import Path
import unicodedata

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1


def normalize(text):
    return unicodedata.normalize("NFC", text)


def object_from_pairs(pairs):
    result = {}
    for raw_key, value in pairs:
        key = normalize(raw_key)
        if key in result:
            raise ValueError("DUPLICATE_KEY")
        result[key] = value
    return result


def signed_i64(token):
    number = int(token)
    if not I64_MIN <= number <= I64_MAX:
        raise ValueError("INTEGER_OUT_OF_RANGE")
    return number


def reject_number(_):
    raise ValueError("INVALID_NUMBER")


def normalize_strings(value):
    if isinstance(value, str):
        return normalize(value)
    if isinstance(value, dict):
        return {key: normalize_strings(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize_strings(item) for item in value]
    return value


def parse(document):
    value = json.loads(
        document,
        object_pairs_hook=object_from_pairs,
        parse_int=signed_i64,
        parse_float=reject_number,
        parse_constant=reject_number,
    )
    return normalize_strings(value)


def canonical(document):
    return json.dumps(
        parse(document), sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def digest(domain, canonical_bytes):
    return hashlib.sha256(b"agentropy.v1/" + domain.encode("ascii") + b"\0" + canonical_bytes)


def check_canonical(case):
    try:
        actual = canonical(case["input_utf8"])
    except ValueError as error:
        return str(error) == case.get("error")
    return (
        actual.hex() == case.get("canonical_hex")
        and digest(case["domain"], actual).hexdigest() == case.get("sha256")
    )


def decide(clauses):
    if "VIOLATED" in clauses:
        return "DENY"
    if not clauses or "UNRESOLVED" in clauses:
        return "HOLD"
    if set(clauses) == {"SATISFIED"}:
        return "ALLOW"
    raise ValueError("unknown clause status")


def check_dsse(case):
    envelope = case["envelope"]
    signature = envelope["signatures"][0]
    payload_type = envelope["payloadType"].encode("utf-8")
    payload = base64.b64decode(envelope["payload"], validate=True)
    pae = b" ".join((b"DSSEv1", str(len(payload_type)).encode(), payload_type,
                     str(len(payload)).encode(), payload))
    if pae.hex() != case["pae_hex"]:
        return False
    public_key = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(case["public_key_base64"], validate=True)
    )
    try:
        public_key.verify(base64.b64decode(signature["sig"], validate=True), pae)
        valid = True
    except InvalidSignature:
        valid = False
    return valid == case["valid"]


def check_contracts():
    schema = parse((ROOT / "spec" / "contract.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    contracts = ROOT / "vectors" / "contracts"
    expected = {f"S{number:02d}.json" for number in range(1, 13)}
    if {path.name for path in contracts.glob("*.json")} != expected:
        raise ValueError("the contract inventory differs from S01–S12")
    for path in sorted(contracts.glob("*.json")):
        try:
            contract = parse(path.read_bytes())
            validator.validate(contract)
            for group, field in (("evidence", "name"), ("preconditions", "id"), ("postconditions", "id")):
                names = [item[field] for item in contract[group]]
                if len(names) != len(set(names)):
                    raise ValueError(f"duplicate {field} in {group}")
        except Exception as error:
            raise ValueError(f"{path.name}: {error}") from error
    return len(expected)


def main():
    suite = json.loads((ROOT / "vectors" / "protocol.json").read_bytes())
    validators = {
        "canonical": check_canonical,
        "decision": lambda case: decide(case["clauses"]) == case["expected"],
        "dsse": check_dsse,
    }
    total = 0
    for category, check in validators.items():
        if not suite[category]:
            raise ValueError(f"no {category} vectors")
        for case in suite[category]:
            if not check(case):
                raise ValueError(f"{category} vector failed: {case['id']}")
            total += 1
    contract_count = check_contracts()
    print(f"{total} protocol vectors and {contract_count} contract schemas passed")


if __name__ == "__main__":
    main()
