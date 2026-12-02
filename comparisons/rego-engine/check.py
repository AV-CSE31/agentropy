"""Check the recorded policy evaluations against a real OPA binary.

`cases.jsonl` holds 25 policy inputs with the results OPA 1.23.0 returned.
`tests/rego_engine.rs` replays the same file through the Rust interpreter the
gate embeds, so both engines are held to one set of answers.
"""

import argparse
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent


def normalized(value):
    """OPA and the interpreter both print sets as lists; compare them unordered."""
    if isinstance(value, list):
        return sorted((normalized(item) for item in value), key=json.dumps)
    if isinstance(value, dict):
        return {key: normalized(item) for key, item in value.items()}
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opa", required=True, help="Path to an OPA 1.x executable")
    opa = parser.parse_args().opa
    cases = [json.loads(line) for line in (HERE / "cases.jsonl").read_text("utf-8").splitlines() if line]
    for index, case in enumerate(cases):
        run = subprocess.run(
            [opa, "eval", "--format", "json", "--stdin-input", "--strict-builtin-errors",
             "--data", str(HERE / f"{case['tool']}.rego"), f"data.gate.{case['rule']}"],
            input=json.dumps(case["input"]), capture_output=True, text=True, check=True,
        )
        observed = json.loads(run.stdout)["result"][0]["expressions"][0]["value"]
        if normalized(observed) != normalized(case["expected"]):
            raise SystemExit(f"case {index} ({case['tool']} {case['rule']}) differs from the record")
    print(f"{len(cases)} recorded evaluations match this OPA.")


if __name__ == "__main__":
    main()
