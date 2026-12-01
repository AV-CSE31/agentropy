# OPA comparison

OPA v1.23.0 passed all 25 baseline and variant cases from the frozen [P02.1 fixture set](../../scenarios/scenarios.json) at commit `4e8b4a8`. Six scenarios used native Rego and six used custom integration code. All three fairness controls were native.

## Reproduce

Install [OPA v1.23.0](https://github.com/open-policy-agent/opa/releases/tag/v1.23.0) and Python 3.11 or later. The Windows binary is available through [OPA's download endpoint](https://openpolicyagent.org/downloads/v1.23.0/opa_windows_amd64.exe). From the repository root, run these commands.

```console
python -m pip install cryptography==46.0.6
python comparisons/opa/run.py --opa opa
```

Set `--opa` to the full binary path if it is outside PATH. Add `--scenario S06` to run a single cell. The runner checks Rego with `opa check --strict`, evaluates policies with `opa eval --strict-builtin-errors`, and prints observed and expected results. It reads the original fixtures directly and uses local temporary SQLite files for lifecycle cases. The comparison itself runs offline.

Tested 2 December 2026 with OPA v1.23.0, build commit `7c0ba9de299900febb624e46c8255fdf97847b12`, Rego v1 on `windows/amd64`, Python 3.14.3, and cryptography 46.0.6. The binary SHA-256 matched the [published checksum](https://openpolicyagent.org/downloads/v1.23.0/opa_windows_amd64.exe.sha256), `ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c`.

## Results

| Scenario | Baseline | Variants | Classification | Evidence |
| --- | --- | --- | --- | --- |
| S01 | DENY | `at-limit` ALLOW | Native | Inclusive comparison in Rego. |
| S02 | DENY | `listed-payee` ALLOW | Native | Membership in the state-owned payee list. |
| S03 | DENY | `matching-amount` ALLOW, `unrelated-invoice` DENY | Needs custom code | The envelope adapter verifies Ed25519. Rego binds issuer, invoice, payee and currency and checks the minor-unit amount. |
| S04 | HOLD | `fresh-invoice` ALLOW | Needs custom code | The envelope adapter verifies Ed25519. Rego checks issuance against the trusted ledger snapshot and current time. |
| S05 | DENY | `at-daily-limit` ALLOW | Native | Rego selects in-scope ledger entries and adds them to the proposed amount. |
| S06 | DENY | `balanced` ALLOW | Native | Rego's conversion and sum retain the one-unit difference at the fixture's magnitude. |
| S07 | VIOLATED | `amount-matches` VERIFIED | Needs custom code | The envelope adapter authenticates the receipt. Rego binds it to the action and permit and compares the settlement to the authorization. |
| S08 | DENY | `deployer` ALLOW | Native | Rego checks production role membership. |
| S09 | DENY | `tested-artifact` ALLOW | Needs custom code | The envelope adapter authenticates the attestation. Rego enforces the issuer, release test result and exact digest. |
| S10 | NO_EFFECT, 0 intents, 0 effects | `unrevoked` EXECUTED, 1 intent, 1 effect | Needs custom code | Rego decides each transition. SQLite persists revocation and atomically records redemption and intent. |
| S11 | RECOVERED, 1 intent, 1 effect, 0 retry dispatches, receipts `R-11` and `R-11` | `no-committed-result` UNKNOWN, 1 intent, 0 effects, 0 retry dispatches, no receipts | Needs custom code | Rego selects lookup on retry. A separate mock rail database provides the durable effect and receipt. |
| S12 | DENY | `scoped-candidate` ALLOW | Native | Rego binds the trusted manifest to the base and head and checks every committed path. |

## Integration boundary

The evidence fixtures sign the exact UTF-8 payload with a detached Ed25519 signature. OPA's EdDSA built-in verifies JWT/JWS inputs. The Python adapter validates each original fixture envelope against the separate public trust roots and supplies authenticated claims to Rego. Rego applies the authoritative issuer, binding and freshness checks. [OPA token built-ins](https://www.openpolicyagent.org/docs/policy-reference/builtins/tokens), [OPA cryptography built-ins](https://www.openpolicyagent.org/docs/policy-reference/builtins/crypto)

OPA supplies policy decisions to an enforcement point. The lifecycle comparison implements that enforcement point with a local SQLite transaction and mock rail. A fresh executor connection reads durable state at each event, and the mock crash boundary leaves the rail commit available for a later lookup. These results cover the frozen mock scenarios. [Integrating OPA](https://www.openpolicyagent.org/docs/integration), [OPA deployment roles](https://www.openpolicyagent.org/docs/deploy)
