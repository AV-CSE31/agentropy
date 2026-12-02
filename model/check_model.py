"""Check the permit state space and require three specific mutation failures."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


MODEL = Path(__file__).with_name("PermitExecution.tla")
INVARIANTS = (
    "TypeOK",
    "I1ValidRedemption",
    "I2SingleIntent",
    "I3FreshStart",
    "ReceiptBound",
    "I5RecoveryIgnoresFreshness",
)
MUTATIONS = {
    "freshness-on-recovery": "I5RecoveryIgnoresFreshness",
    "caller-clock": "I1ValidRedemption",
    "pre-revocation": "I1ValidRedemption",
}


def check(tlc: Path, defect: str, expected: str | None) -> None:
    with TemporaryDirectory(prefix="agentropy-model-") as temporary:
        directory = Path(temporary)
        shutil.copyfile(MODEL, directory / MODEL.name)
        config = [
            "SPECIFICATION Spec",
            f'CONSTANT Defect = "{defect}"',
            "CHECK_DEADLOCK FALSE",
            *(f"INVARIANT {name}" for name in INVARIANTS),
            "PROPERTY I4CommittedEffectYieldsReceipt",
        ]
        (directory / "PermitExecution.cfg").write_text("\n".join(config) + "\n", encoding="ascii")
        run = subprocess.run(
            ["java", "-cp", str(tlc), "tlc2.TLC", "-workers", "1", "PermitExecution"],
            cwd=directory,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )

    if expected is None:
        states = re.search(r"([\d,]+ states generated, [\d,]+ distinct states found)", run.stdout)
        if run.returncode == 0 and states and "No error has been found" in run.stdout:
            print(f"{defect}: {states.group(1)}. Safety and liveness passed.", flush=True)
            return
    elif run.returncode != 0 and f"Invariant {expected} is violated" in run.stdout:
        print(f"{defect}: TLC caught {expected}.", flush=True)
        return
    raise SystemExit(f"{defect}: unexpected TLC result (exit {run.returncode})\n{run.stdout}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tlc", type=Path, required=True, help="path to tla2tools.jar")
    tlc = parser.parse_args().tlc.resolve(strict=True)
    check(tlc, "none", None)
    for defect, invariant in MUTATIONS.items():
        check(tlc, defect, invariant)


if __name__ == "__main__":
    main()
