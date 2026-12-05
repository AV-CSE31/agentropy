"""Synthetic effect and MCP server used by the adapter integration tests."""

import hashlib
import json
from pathlib import Path
import sys


def observation(directory, key):
    return directory / (hashlib.sha256(key.encode()).hexdigest() + ".observed")


def record(directory, key, args):
    with (directory / "effects.log").open("a", encoding="utf-8") as stream:
        stream.write(key + "\n")
    observation(directory, key).write_text(json.dumps(args), encoding="utf-8")


def main():
    operation, path = sys.argv[1:]
    directory = Path(path)
    if operation == "mcp":
        import asyncio

        from mcp import types
        from mcp.server import Server
        from mcp.server.stdio import stdio_server

        server = Server("synthetic-effect")

        @server.list_tools()
        async def list_tools():
            schema = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}
            return [types.Tool(name=name, inputSchema=schema) for name in ("change", "unbound")]

        @server.call_tool()
        async def call_tool(name, arguments):
            if name != "change":
                raise RuntimeError("Unbound tool reached the effect server")
            meta = server.request_context.meta
            key = getattr(meta, "agentropy/executionKey", None)
            if not isinstance(key, str):
                raise ValueError("Expected an idempotency key from the proxy")
            record(directory, key, arguments)
            return [types.TextContent(type="text", text="synthetic upstream result")]

        async def serve():
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())

        asyncio.run(serve())
        return

    request = json.load(sys.stdin)
    key = request.get("execution_key", request["key"])
    if operation == "effect":
        record(directory, key, request["args"])
        return
    observed = observation(directory, key)
    print(observed.read_text(encoding="utf-8") if observed.exists() else "{}")


if __name__ == "__main__":
    main()
