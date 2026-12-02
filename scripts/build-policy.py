"""Compile the checked-in contract policy with the pinned OPA compiler."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory


OPA_VERSION = "1.23.0"
POLICY = Path(__file__).resolve().parents[1] / "policy"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opa", default=shutil.which("opa"), help="Path to pinned OPA executable")
    parser.add_argument("--check", action="store_true", help="Verify the embedded artifact is current")
    args = parser.parse_args()
    if args.opa is None:
        parser.error(f"OPA {OPA_VERSION} is required to rebuild the module. Pass --opa or set PATH")
    version = subprocess.check_output([args.opa, "version"], text=True, encoding="utf-8")
    if f"Version: {OPA_VERSION}" not in version.splitlines():
        parser.error(f"expected OPA {OPA_VERSION}")

    subprocess.run([args.opa, "check", "--strict", POLICY / "contract.rego"], check=True)
    with TemporaryDirectory(prefix="agentropy-policy-") as temp:
        bundle = Path(temp) / "contract.tar.gz"
        subprocess.run(
            [
                args.opa, "build", "--target", "wasm",
                "--entrypoint", "agentropy/contract/results",
                "--output", bundle, "contract.rego",
            ],
            cwd=POLICY,
            check=True,
        )
        with tarfile.open(bundle, "r:gz") as archive:
            module = archive.extractfile("/policy.wasm")
            if module is None:
                raise RuntimeError("OPA bundle does not contain a Wasm module")
            wasm = module.read()
    target = POLICY / "contract.wasm"
    if args.check:
        if target.read_bytes() != wasm:
            parser.error("policy/contract.wasm differs from a fresh compile")
        print("Embedded policy matches a fresh compile.")
    else:
        target.write_bytes(wasm)


if __name__ == "__main__":
    main()
