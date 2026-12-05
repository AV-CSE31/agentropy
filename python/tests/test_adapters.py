"""Run with AGENTROPY_BIN set to a built Agentropy executable."""

import asyncio
from datetime import timedelta
from hashlib import sha256
from http.server import ThreadingHTTPServer
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
from socket import create_connection
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from agentropy import Agentropy
from agentropy.service import ServiceConfiguration, _handler


_PYTHON_DIR = Path(__file__).resolve().parents[1]
_FIXTURE = Path(__file__).with_name("adapter_fixture.py").resolve()
_BINARY = os.environ.get("AGENTROPY_BIN")
_POLICY = """
package gate

import rego.v1

pre := {"required": ["request-permitted"], "passed": passed, "hold": hold}
passed contains "request-permitted" if {
    input.principal == "fixture-agent"
    input.args.id != "denied"
}
hold contains "dba-approval" if {
    input.args.id == "held"
    not input.approval.by
}

post := {"required": ["recorded"], "passed": confirmed}
confirmed contains "recorded" if input.observed.id == input.args.id
"""


@unittest.skipUnless(_BINARY, "set AGENTROPY_BIN to run executable integration tests")
class AdaptersTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="adapter-fixture-", dir=_PYTHON_DIR.parent)
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        self.binary = str(Path(_BINARY).resolve())
        self.gate = Agentropy(self.binary)
        self.dba = self.gate.generate_key("fixture-dba")
        (self.path / "binding.rego").write_text(_POLICY, encoding="utf-8")

        def command(operation):
            return {"command": [sys.executable, str(_FIXTURE), operation, str(self.path)]}

        self.config = self.write_json("gate.json", {
            "database": "gate.sqlite",
            "receipt_signer": self.gate.generate_key("fixture-receipt"),
            "bindings": [{
                "tool": "change",
                "policy": "binding.rego",
                "key": [["id"]],
                "effect": command("effect"),
                "confirm": command("observe"),
                "approver_keys": {self.dba["id"]: self.dba["public_key"]},
            }],
        })

    def write_json(self, name, value):
        path = self.path / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_hook_denies_asks_and_preserves_host_permission(self):
        def hook(proposal, config=self.config):
            args = [
                sys.executable, "-m", "agentropy.claude_hook", "--binary", self.binary,
                "--config", str(config), "--principal", "fixture-agent",
                "--tool-name", "mcp__fixture__change", "--binding", "change",
            ]
            event = {
                "hook_event_name": "PreToolUse", "tool_name": "mcp__fixture__change",
                "tool_input": {"id": proposal},
            }
            run = subprocess.run(args, input=json.dumps(event), text=True, capture_output=True, check=True)
            return json.loads(run.stdout)

        self.assertEqual(hook("denied")["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(hook("held")["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertEqual(hook("allowed"), {})
        shadow = self.write_json("shadow.json", {**json.loads(self.config.read_text()), "shadow": True})
        self.assertEqual(hook("denied", shadow), {})
        self.assertFalse((self.path / "effects.log").exists())

    def test_service_requires_bearer_and_matching_approver_signature(self):
        caller, approver, other_caller = (secrets.token_urlsafe(32) for _ in range(3))
        config = self.write_json("service.json", {
            "gate_config": self.config.name,
            "identities": {
                sha256(caller.encode()).hexdigest(): {"principal": "fixture-agent", "role": "caller"},
                sha256(approver.encode()).hexdigest(): {"principal": self.dba["id"], "role": "approver"},
                sha256(other_caller.encode()).hexdigest(): {"principal": "other-agent", "role": "caller"},
            },
        })
        handler = _handler(self.gate, ServiceConfiguration(config))
        server = None
        if os.environ.get("AGENTROPY_TEST_TCP") == "1":
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            worker = Thread(target=server.serve_forever)
            worker.start()
            self.addCleanup(server.server_close)
            self.addCleanup(worker.join)
            self.addCleanup(server.shutdown)

        class RequestStream:
            def __init__(self, request):
                self.input = BytesIO(request)
                self.output = BytesIO()

            def settimeout(self, seconds):
                pass

            def makefile(self, mode, buffering):
                return self.input

            def sendall(self, data):
                self.output.write(data)

        def post(route, body, token=None):
            body = json.dumps(body).encode()
            headers = [f"POST {route} HTTP/1.0", "Content-Type: application/json", f"Content-Length: {len(body)}"]
            if token is not None:
                headers.append("Authorization: Bearer " + token)
            request = "\r\n".join(headers).encode() + b"\r\n\r\n" + body
            if server is None:
                stream = RequestStream(request)
                handler(stream, ("127.0.0.1", 12345), None)
                raw_response = stream.output.getvalue()
            else:
                with create_connection(server.server_address, timeout=10) as connection:
                    connection.sendall(request)
                    with connection.makefile("rb") as response:
                        raw_response = response.read()
            header, response = raw_response.split(b"\r\n\r\n", 1)
            return int(header.split()[1]), json.loads(response)

        call = {"tool": "change", "args": {"id": "held"}}
        self.assertEqual(post("/call", call)[0], 401)
        self.assertEqual(post("/call", {**call, "principal": "fixture-dba"}, caller)[0], 400)
        status, held = post("/call", call, caller)
        self.assertEqual((status, held["status"]), (200, "HELD"))
        review = {"challenge": held["challenge"]}
        self.assertEqual(post("/review", review, caller)[0], 403)
        status, pending = post("/review", review, approver)
        self.assertEqual(status, 200)
        self.assertEqual(pending["request"]["args"], call["args"])
        self.assertEqual(pending["request"]["principal"], "fixture-agent")
        envelope = self.gate.gate_sign_approval(
            signer=self.dba, tool="change", key=held["key"], challenge=held["challenge"],
        )
        approval = {"tool": "change", "key": held["key"], "approval": envelope}
        self.assertEqual(post("/approve", approval, caller)[0], 403)
        wrong_signer = self.gate.generate_key("fixture-other")
        wrong = self.gate.gate_sign_approval(
            signer=wrong_signer, tool="change", key=held["key"], challenge=held["challenge"],
        )
        self.assertEqual(post("/approve", {**approval, "approval": wrong}, approver)[0], 403)
        forged_signer = self.gate.generate_key(self.dba["id"])
        forged = self.gate.gate_sign_approval(
            signer=forged_signer, tool="change", key=held["key"], challenge=held["challenge"],
        )
        self.assertEqual(post("/approve", {**approval, "approval": forged}, approver)[0], 422)
        self.assertEqual(post("/approve", approval, approver), (200, True))
        status, done = post("/call", call, caller)
        self.assertEqual((status, done["status"]), (200, "VERIFIED"))
        status, conflict = post("/call", call, other_caller)
        self.assertEqual((status, conflict["status"], conflict["reason"]), (200, "DENIED", "KEY_CONFLICT"))
        self.assertIsNone(conflict["receipt"])

    def test_mcp_forwards_once_and_reports_refusal(self):
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError:
            self.skipTest("install the optional MCP SDK to test the proxy")

        proxy = self.write_json("proxy.json", {
            "gate_config": self.config.name,
            "principal": "fixture-agent",
            "upstream": [sys.executable, str(_FIXTURE), "mcp", str(self.path)],
            "tools": {"change": "change"},
        })

        async def call():
            command = StdioServerParameters(
                command=sys.executable, env={"PYTHONPATH": str(_PYTHON_DIR)},
                args=["-m", "agentropy.mcp_proxy", "--config", str(proxy), "--binary", self.binary],
            )
            async with stdio_client(command) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=90)) as client:
                    await client.initialize()
                    self.assertEqual([tool.name for tool in (await client.list_tools()).tools], ["change"])
                    self.assertTrue((await client.call_tool("unbound", {"id": "allowed"})).isError)
                    denied = await client.call_tool("change", {"id": "denied"})
                    self.assertTrue(denied.isError)
                    self.assertEqual(denied.meta["agentropy/outcome"]["status"], "DENIED")
                    held = await client.call_tool("change", {"id": "held"})
                    self.assertTrue(held.isError)
                    self.assertIn("Approval challenge", held.content[0].text)
                    self.assertFalse((self.path / "effects.log").exists())
                    verified = await client.call_tool("change", {"id": "allowed"})
                    self.assertFalse(verified.isError)
                    self.assertEqual(verified.content[0].text, "synthetic upstream result")
                    outcome = verified.meta["agentropy/outcome"]
                    replayed = await client.call_tool("change", {"id": "allowed"})
                    replay = replayed.meta["agentropy/outcome"]
                    self.assertTrue(replay["replayed"])
                    self.assertEqual(replay["receipt"], outcome["receipt"])
                    self.assertEqual(len((self.path / "effects.log").read_text().splitlines()), 1)

        asyncio.run(call())
