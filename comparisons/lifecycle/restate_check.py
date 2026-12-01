"""Run S10/S11 through a local Restate server and restartable SDK processes."""

import argparse
import json
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen
from uuid import uuid4

import restate
import uvicorn

from fixture import CRASH_EXIT, authorize, cases, dispatch_or_recover, initialize, observe, redeem, revoke, set_clock

SERVICE = "AgentropyLifecycle"


def worker(directory, port):
    case = json.loads((directory / "fixture.json").read_text(encoding="utf-8"))
    lifecycle = restate.Service(SERVICE)

    @lifecycle.handler()
    async def dispatch(ctx: restate.Context, action: dict) -> dict:
        if action != case["action"]:
            raise restate.TerminalError("action differs from the trusted synthetic fixture")
        await ctx.run_typed("authorize", authorize, directory=directory, case=case)
        await ctx.run_typed("revoke", revoke, directory=directory, case=case)
        if not await ctx.run_typed("redeem and save dispatch intent", redeem, directory=directory, case=case):
            return {"result": "NO_EFFECT"}
        return await ctx.run_typed("finish dispatch", dispatch_or_recover, directory=directory, case=case)

    uvicorn.run(restate.app([lifecycle]), host="127.0.0.1", port=port, log_level="warning")


def api(url, data=None, *, idempotency_key=None):
    headers = {"Content-Type": "application/json"}
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    encoded = json.dumps(data).encode("utf-8") if data is not None else None
    with urlopen(Request(url, data=encoded, headers=headers), timeout=35) as response:
        return json.load(response)


@contextmanager
def worker_process(directory, port):
    process = subprocess.Popen([sys.executable, __file__, "--worker", str(directory), "--port", str(port)])
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"Restate SDK process returned {process.returncode} during startup")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise TimeoutError("Restate SDK service did not open its loopback port")
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)


def evaluate(admin, ingress, port):
    print(f"Restate SDK {version('restate-sdk')} / server {api(admin + '/version')}", flush=True)
    registered = False
    for name, case, expected in cases():
        with TemporaryDirectory(prefix="agentropy-restate-") as folder:
            directory = Path(folder)
            initialize(directory, case)
            events = case["state"]["events"]
            crashes = case["id"] == "S11"
            set_clock(directory, events[2] if crashes else events[-1])
            idempotency_key = f"{case['state']['permit_id']}-{uuid4()}"
            with worker_process(directory, port) as process:
                if not registered:
                    api(admin + "/deployments", {"uri": f"http://127.0.0.1:{port}", "use_http_11": True})
                    registered = True
                accepted = api(
                    ingress + f"/restate/send/{SERVICE}/dispatch", case["action"], idempotency_key=idempotency_key
                )
                attach = ingress + "/restate/attach/" + accepted["invocationId"]
                if crashes:
                    exit_code = process.wait(timeout=30)
                    if exit_code != CRASH_EXIT:
                        raise RuntimeError(f"{name}: crash worker returned {exit_code}")
                else:
                    results = [api(attach)]
            if crashes:
                set_clock(directory, events[3])
                with worker_process(directory, port):
                    results = [api(attach)]
                    for event in events[4:]:
                        set_clock(directory, event)
                        results.append(api(attach))
            observed = observe(directory, case, results)
            if observed != expected:
                raise ValueError(f"{name}: expected {expected}, observed {observed}")
            print(f"{name} PASS {json.dumps(observed, sort_keys=True)}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin", default="http://127.0.0.1:9070")
    parser.add_argument("--ingress", default="http://127.0.0.1:8080")
    parser.add_argument("--port", type=int, default=9080)
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker, args.port)
    else:
        evaluate(args.admin, args.ingress, args.port)
