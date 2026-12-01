# Agentropy

Agentropy is a planned Rust extension for OPA that binds signed evidence to proposed actions, issues single-use permits, and verifies observed outcomes. The [project plan](AGENTROPY_PLAN.md) describes the architecture and acceptance checks. The project uses the [Apache-2.0 license](LICENSE).

## Preregistration

The [scenario fixtures and decision rule](scenarios/README.md) define the build-or-adopt comparison across payments, deployments, and coding. The scenarios include three authorization controls and specify the expected decisions and effects before any tool is evaluated.

The [G2 decision](comparisons/G2_DECISION.md) selects the extension based on the completed policy, signing, and durability comparisons. P03 begins once the separate Veridian regression suite clears G1.

## Local checks

Run these from the repository root with Cargo and PowerShell 7 installed. Both checks are configured in CI on Linux and Windows.

```console
cargo metadata --locked --no-deps --format-version 1
pwsh -NoProfile -File scripts/check-preregistration.ps1
```

## Project gates

| Gate | Required evidence |
| --- | --- |
| G1 | The separate Veridian regression suite reports zero expected failures. |
| G2 | The tool comparison and decision memo apply the preregistered build-or-adopt rule. |
| G3 | The model and mutation checks pass, and the normative vectors and contracts validate. Rust kernel work starts after G3. |
| G4 | The kernel agrees with corrected Veridian on every normative vector before persistence work starts. |
| G5 | The security and comparison checks are complete and there are no open critical findings before release. |
