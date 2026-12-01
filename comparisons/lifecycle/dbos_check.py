"""Run S10/S11 through DBOS with an on-disk workflow checkpoint database."""

import json
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from dbos import DBOS, SetWorkflowID

from fixture import (
    CRASH_EXIT,
    RESULT_PREFIX,
    authorize,
    cases,
    dispatch_or_recover,
    initialize,
    observe,
    redeem,
    revoke,
    set_clock,
)


@DBOS.step()
def issue_permit(directory, case):
    authorize(Path(directory), case)


@DBOS.step()
def apply_revocation(directory, case):
    revoke(Path(directory), case)


@DBOS.step()
def save_dispatch_intent(directory, case):
    return redeem(Path(directory), case)


@DBOS.step()
def finish_dispatch(directory, case):
    return dispatch_or_recover(Path(directory), case)


@DBOS.workflow()
def dispatch_workflow(directory, case):
    issue_permit(directory, case)
    apply_revocation(directory, case)
    if not save_dispatch_intent(directory, case):
        return {"result": "NO_EFFECT"}
    return finish_dispatch(directory, case)


def worker(directory):
    case = json.loads((directory / "fixture.json").read_text(encoding="utf-8"))
    DBOS(
        config={
            "name": "agentropy-g2",
            "application_version": "p02.3-v1",
            "system_database_url": f"sqlite:///{(directory / 'dbos.sqlite3').as_posix()}",
        }
    )
    DBOS.launch()
    try:
        with SetWorkflowID(case["state"]["permit_id"]):
            result = dispatch_workflow(str(directory), case)
        print(RESULT_PREFIX + json.dumps(result), flush=True)
    finally:
        DBOS.destroy()


def evaluate():
    print(f"DBOS SDK {version('dbos')}", flush=True)
    for name, case, expected in cases():
        with TemporaryDirectory(prefix="agentropy-dbos-") as folder:
            directory = Path(folder)
            initialize(directory, case)
            results = []
            events = case["state"]["events"]
            stages = events[2:] if case["id"] == "S11" else [events[-1]]
            for event in stages:
                set_clock(directory, event)
                attempt = subprocess.run(
                    [sys.executable, __file__, str(directory)], capture_output=True, text=True, timeout=30
                )
                crashed = event["operation"].startswith(("mock_commit_then_crash", "crash_before"))
                expectation = CRASH_EXIT if crashed else 0
                if attempt.returncode != expectation:
                    raise RuntimeError(f"{name}: worker returned {attempt.returncode}\n{attempt.stderr}\n{attempt.stdout}")
                if not crashed:
                    line = next(line for line in attempt.stdout.splitlines() if line.startswith(RESULT_PREFIX))
                    results.append(json.loads(line.removeprefix(RESULT_PREFIX)))
            observed = observe(directory, case, results)
            if observed != expected:
                raise ValueError(f"{name}: expected {expected}, observed {observed}")
            print(f"{name} PASS {json.dumps(observed, sort_keys=True)}", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        worker(Path(sys.argv[1]))
    else:
        evaluate()
