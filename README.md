# Agentropy

Agentropy is a planned Rust library for checking an agent action against a correctness contract, issuing a single-use permit, and verifying the observed outcome. This workspace is at the repository setup stage. The [project plan](AGENTROPY_PLAN.md) describes the proposed architecture and acceptance checks.

## Local check

Run this from the repository root with Cargo installed. The same command is configured in CI on Linux and Windows.

```console
cargo metadata --locked --no-deps --format-version 1
```

## Project gates

| Gate | Required evidence |
| --- | --- |
| G1 | The separate Veridian regression suite reports zero expected failures. |
| G2 | The tool comparison and decision memo apply the preregistered build-or-adopt rule. |
| G3 | The model and mutation checks pass, and the normative vectors and contracts validate. Rust kernel work starts after G3. |
| G4 | The kernel agrees with corrected Veridian on every normative vector before persistence work starts. |
| G5 | The security and comparison checks are complete and there are no open critical findings before release. |
