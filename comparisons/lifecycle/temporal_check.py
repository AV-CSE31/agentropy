"""Run S10/S11 using a Temporal development server and separate worker processes."""

import argparse
import asyncio
import json
import sys
from contextlib import asynccontextmanager
from datetime import timedelta
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from temporalio import activity, workflow
from temporalio.client import Client
from temporalio.common import RetryPolicy
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from fixture import CRASH_EXIT, authorize, cases, dispatch_or_recover, initialize, observe, redeem, revoke, set_clock


@activity.defn
async def permit_step(request: dict) -> dict | None:
    directory, case = Path(request["directory"]), request["case"]
    match request["operation"]:
        case "authorize":
            authorize(directory, case)
        case "revoke":
            revoke(directory, case)
        case "redeem":
            return {"redeemed": redeem(directory, case)}
        case "finish dispatch":
            return dispatch_or_recover(directory, case)
        case _:
            raise ValueError("unrecognized lifecycle operation")


@workflow.defn(sandboxed=False)
class Lifecycle:
    @workflow.run
    async def run(self, request: dict) -> dict:
        for operation in ("authorize", "revoke", "redeem", "finish dispatch"):
            result = await workflow.execute_activity(
                permit_step,
                {**request, "operation": operation},
                start_to_close_timeout=timedelta(seconds=3),
                retry_policy=RetryPolicy(initial_interval=timedelta(milliseconds=200), maximum_attempts=8),
            )
            if operation == "redeem" and not result["redeemed"]:
                return {"result": "NO_EFFECT"}
        return result


async def run_worker(target, task_queue):
    client = await Client.connect(target)
    await Worker(client, task_queue=task_queue, workflows=[Lifecycle], activities=[permit_step]).run()


@asynccontextmanager
async def worker_process(target, task_queue):
    process = await asyncio.create_subprocess_exec(sys.executable, __file__, "--worker", target, task_queue)
    try:
        yield process
    finally:
        if process.returncode is None:
            process.terminate()
            await process.wait()


async def evaluate(server):
    print(f"Temporal Python SDK {version('temporalio')}", flush=True)
    async with await WorkflowEnvironment.start_local(dev_server_existing_path=server) as environment:
        client = environment.client
        target = client.service_client.config.target_host
        for name, case, expected in cases():
            with TemporaryDirectory(prefix="agentropy-temporal-") as folder:
                directory = Path(folder)
                initialize(directory, case)
                events = case["state"]["events"]
                crashes = case["id"] == "S11"
                set_clock(directory, events[2] if crashes else events[-1])
                key = name.replace("/", "-")
                async with worker_process(target, key) as process:
                    handle = await client.start_workflow(
                        Lifecycle.run, {"directory": str(directory), "case": case}, id=key, task_queue=key
                    )
                    if crashes:
                        exit_code = await asyncio.wait_for(process.wait(), 25)
                        if exit_code != CRASH_EXIT:
                            raise RuntimeError(f"{name}: crash worker returned {exit_code}")
                    else:
                        results = [await asyncio.wait_for(handle.result(), 25)]
                if crashes:
                    set_clock(directory, events[3])
                    async with worker_process(target, key):
                        results = [await asyncio.wait_for(handle.result(), 25)]
                    for event in events[4:]:
                        set_clock(directory, event)
                        retry = client.get_workflow_handle(key)
                        results.append(await asyncio.wait_for(retry.result(), 15))
                observed = observe(directory, case, results)
                if observed != expected:
                    raise ValueError(f"{name}: expected {expected}, observed {observed}")
                print(f"{name} PASS {json.dumps(observed, sort_keys=True)}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", help="path to a local Temporal CLI executable")
    parser.add_argument("--worker", nargs=2, metavar=("TARGET", "TASK_QUEUE"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    asyncio.run(run_worker(*args.worker) if args.worker else evaluate(args.server))
