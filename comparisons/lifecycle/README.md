# Durable execution comparison (P02.3)

The three runners use the frozen S10 and S11 fixtures at `4e8b4a8`. A separate SQLite mock rail commits the effect and receipt under a key derived from the permit and exact action. The crash worker exits after the effect commit and before the engine obtains its result. The recovery worker runs against the same rail and workflow identity. The before-commit variant exits before a mock effect exists.

## Results

Each engine passed all four cases on 2 December 2026.

| Case | Result | Dispatch intents | Committed effects | Retry dispatches | Receipts on retry |
| --- | --- | ---: | ---: | ---: | --- |
| S10 baseline | NO_EFFECT | 0 | 0 | — | — |
| S10 unrevoked | EXECUTED | 1 | 1 | — | — |
| S11 baseline | RECOVERED | 1 | 1 | 0 | `R-11`, `R-11` |
| S11 no committed result | UNKNOWN | 1 | 0 | 0 | None |

| Engine | Tested version | Observed recovery mechanism |
| --- | --- | --- |
| Restate | Server 1.8.1-hotfix.3, Python SDK 1.5.5, Uvicorn 0.55.0 on Ubuntu WSL | The server resumed the interrupted durable step after the SDK process restarted. Invocation attachment returned the recorded result on the next attempt. |
| Temporal | CLI 1.10.1, development server 1.32.2, Python SDK 1.37.0 on Windows | The server redelivered the activity after the worker exited. Restarting the worker recovered the rail observation, and the existing workflow handle returned the cached result. |
| DBOS | Python SDK 3.7.0 and its SQLite system database on Windows | A new process opened the same workflow ID and continued from checkpointed steps. Further invocations returned the completed workflow result. |

Agentropy owns approval binding, revocation, the atomic redemption-and-enqueue transaction, and the choice to reconcile an uncertain result through an authoritative lookup. The mock rail owns idempotency and records the committed receipt. The workflow engines journal their own progress, so the crash between the rail commit and the workflow checkpoint remains a boundary the integration must handle. These tests cover executor process loss while the engine stays available. The harness injects fixture event times and the tests assess recovery after expiry. G3's model checks remain the acceptance for the general protocol invariants.

## Reproduce

Use a separate Python 3.12 environment. Install only the SDKs for the selected engines.

```console
python -m pip install dbos==3.7.0
python comparisons/lifecycle/dbos_check.py
python -m pip install temporalio==1.37.0
python comparisons/lifecycle/temporal_check.py --server /path/to/temporal
```

For Restate, run the following from the repository root on Linux or WSL. In the first shell, launch the checksum-verified binary with a temporary data directory and loopback listeners.

```sh
export RESTATE_ADMIN__BIND_ADDRESS=127.0.0.1:29070
export RESTATE_INGRESS__BIND_ADDRESS=127.0.0.1:28080
restate-server --base-dir "$(mktemp -d)" --bind-ip 127.0.0.1 \
  --bind-port 25122 --listen-mode tcp --default-num-partitions 1 --no-logo
```

In the second shell, run the comparison. The runner launches and stops its synthetic SDK workers. Stop the server with Ctrl+C after the run.

```sh
python -m pip install restate-sdk==1.5.5 uvicorn==0.55.0
python comparisons/lifecycle/restate_check.py --admin http://127.0.0.1:29070 \
  --ingress http://127.0.0.1:28080 --port 29080
```

[Restate release and checksums](https://github.com/restatedev/restate/releases/tag/v1.8.1-hotfix.3), [Temporal CLI releases](https://github.com/temporalio/cli/releases/tag/v1.10.1), [DBOS SDK](https://github.com/dbos-inc/dbos-transact-py)
