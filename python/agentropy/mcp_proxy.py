"""Expose a fixed set of MCP stdio tools through Agentropy."""

import argparse
import asyncio
from datetime import timedelta
import json
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

from . import Agentropy, AgentropyError, Object


_EXECUTION_KEY = "agentropy/executionKey"
_GATE_OUTCOME = "agentropy/outcome"


class ProxyConfiguration:
    def __init__(self, path: Path) -> None:
        path = path.resolve()
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, dict):
            raise ValueError("Expected a proxy configuration object")

        def field(name: str) -> str:
            value = data.get(name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"Expected a non-empty {name}")
            return value

        self.gate_config = path.parent / field("gate_config")
        self.principal = field("principal")
        command = data.get("upstream")
        if not isinstance(command, list) or not command or not all(
            isinstance(value, str) and value for value in command
        ):
            raise ValueError("Expected upstream to be a non-empty command array")
        self.upstream = StdioServerParameters(command=command[0], args=command[1:], cwd=path.parent)

        tools = data.get("tools")
        if not isinstance(tools, dict) or not tools or not all(
            name and isinstance(binding, str) and binding for name, binding in tools.items()
        ):
            raise ValueError("Expected tools to map upstream tool names to gate bindings")
        if len(set(tools.values())) != len(tools):
            raise ValueError("Each forwarded tool requires its own gate binding")
        self.tools: dict[str, str] = tools

        timeout = data.get("upstream_timeout_seconds", 30)
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            raise ValueError("Expected upstream_timeout_seconds between 1 and 3600")
        self.timeout = timedelta(seconds=timeout)


async def _tool_definitions(session: ClientSession, allow: dict[str, str]) -> list[types.Tool]:
    definitions = {}
    cursor = None
    seen_cursors = set()
    while True:
        params = types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
        page = await session.list_tools(params=params)
        for tool in page.tools:
            if tool.name in allow:
                if tool.name in definitions:
                    raise ValueError(f"Upstream listed {tool.name} more than once")
                definitions[tool.name] = types.Tool(
                    name=tool.name,
                    title=tool.title,
                    description=tool.description,
                    inputSchema=tool.inputSchema,
                )
        cursor = page.nextCursor
        if cursor is None:
            break
        if cursor in seen_cursors:
            raise ValueError("Upstream repeated a tool-list pagination cursor")
        seen_cursors.add(cursor)
    missing = allow.keys() - definitions.keys()
    if missing:
        raise ValueError(f"Upstream did not list configured tools ({', '.join(sorted(missing))})")
    return [definitions[name] for name in sorted(definitions)]


def _tool_message(text: str, *, outcome: Object | None = None) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        isError=outcome is None or outcome.get("status") != "VERIFIED",
        _meta={_GATE_OUTCOME: outcome} if outcome is not None else None,
    )


def _report(outcome: Object) -> types.CallToolResult:
    status = outcome.get("status", "UNKNOWN")
    reason = outcome.get("reason", "INVALID_RESPONSE")
    details = f"Agentropy returned {status} ({reason})."
    if outcome.get("key") is not None:
        details += f" Business key {outcome['key']}."
    if isinstance(outcome.get("challenge"), str):
        details += f" Approval challenge {outcome['challenge']}."
    if outcome.get("replayed"):
        details += " This is a recorded result."
    return _tool_message(details, outcome=outcome)


async def _call_tool(
    gate: Agentropy,
    proxy: ProxyConfiguration,
    upstream: ClientSession,
    name: str,
    arguments: Object,
) -> types.CallToolResult:
    binding = proxy.tools.get(name)
    if binding is None:
        return _tool_message("Agentropy has no configured binding for this tool.")

    try:
        check = await asyncio.to_thread(
            gate.gate_check,
            config=proxy.gate_config,
            tool=binding,
            principal=proxy.principal,
            args=arguments,
            isolate_replay=True,
        )
        if check.get("status") != "ALLOWED":
            return _report(check)
        intent, request = check.get("intent"), check.get("request")
        if not intent or not isinstance(request, dict):
            return _tool_message("Agentropy did not return a dispatch intent.")
        checked_args = request.get("args")
        execution_key = request.get("execution_key")
        if not isinstance(checked_args, dict) or not isinstance(execution_key, str):
            return _tool_message("Agentropy returned an invalid dispatch request.")

        result = None
        try:
            result = await upstream.call_tool(name, checked_args, meta={_EXECUTION_KEY: execution_key})
        except Exception:
            # Transport and tool errors can occur after an upstream commit.
            pass
        effect = "succeeded" if result is not None and not result.isError else "unknown"
        outcome = await asyncio.to_thread(
            gate.gate_confirm, config=proxy.gate_config, intent=intent, effect=effect
        )
    except AgentropyError as error:
        return _tool_message(f"Agentropy could not complete this call ({error.code}).")

    if outcome.get("status") == "VERIFIED" and result is not None and not result.isError:
        return types.CallToolResult(
            content=result.content,
            structuredContent=result.structuredContent,
            _meta={_GATE_OUTCOME: outcome},
        )
    return _report(outcome)


async def serve(gate: Agentropy, proxy: ProxyConfiguration) -> None:
    await asyncio.to_thread(gate.gate_validate, config=proxy.gate_config)
    async with stdio_client(proxy.upstream) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=proxy.timeout) as upstream:
            await upstream.initialize()
            definitions = await _tool_definitions(upstream, proxy.tools)
            server = Server("agentropy")

            @server.list_tools()
            async def list_tools() -> list[types.Tool]:
                return definitions

            @server.call_tool()
            async def call_tool(name: str, arguments: Object) -> types.CallToolResult:
                return await _call_tool(gate, proxy, upstream, name, arguments)

            async with stdio_server() as (server_read, server_write):
                await server.run(server_read, server_write, server.create_initialization_options())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path, help="Trusted proxy configuration")
    parser.add_argument("--binary", help="Path to the Agentropy executable")
    options = parser.parse_args()
    try:
        asyncio.run(serve(Agentropy(options.binary), ProxyConfiguration(options.config)))
    except Exception as error:
        print(f"Agentropy MCP proxy failed ({error})", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
