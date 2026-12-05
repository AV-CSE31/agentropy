# Agentropy adapters

Build Agentropy and install the Python package from the repository root. Set
`AGENTROPY_BIN` to the executable path or pass `--binary` to an adapter. The
executable is `target/release/agentropy.exe` on Windows.

```console
cargo build --locked --release
python -m pip install ./python
```

The adapters use the [gate binding configuration](../spec/gate.md). Keep the
gate configuration, ledger, issuer keys, fact and confirmation commands, and
downstream credentials under operator control. For enforcement, run the gate
and its effect under a trusted OS identity with write access to those assets.

## MCP stdio proxy

Install the optional MCP Python SDK and then configure the proxy. The `tools`
object maps each exposed upstream tool name to its gate binding. A relative
gate path resolves in the proxy configuration directory. The upstream process
starts in that same directory.

```console
python -m pip install "./python[mcp]"
```

```json
{
  "gate_config": "gate.json",
  "principal": "coding-agent",
  "upstream": ["python", "tool_server.py"],
  "tools": {"run_sql": "run_sql"},
  "upstream_timeout_seconds": 30
}
```

Register the proxy as a stdio server in the MCP client. For a server named
`agentropy`, the command is `python` and its arguments are
`["-m", "agentropy.mcp_proxy", "--config", "PATH_TO_PROXY_JSON"]`. Give that
client the proxy as its only connection to the upstream tools. The proxy
discovers tool schemas once on startup and exposes only the configured names.
It checks each call before forwarding the authorized arguments, then uses the
binding's confirmation source to verify the effect. It forwards tools over
stdio. [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

Omit `effect` in a binding whose execution belongs to the proxy. Keep its
`confirm` command configured to read the downstream state.

The upstream call receives the gate's per-attempt idempotency key in MCP request
metadata under `agentropy/executionKey`. Configure the upstream tool to honor
that key and the binding's trusted confirmation source to find the committed
effect for that attempt. An upstream transport or tool error triggers a lookup
without assuming the effect failed. A replay reports the gate's previous
outcome. Fresh verified calls also return the original MCP content. The gate
outcome and any receipt are in result metadata under `agentropy/outcome`.

With `"shadow": true` in the gate configuration, requests return the recorded
shadow decision and the proxy forwards no effects. The configured principal
applies to all calls on that local proxy process.

## Claude Code `PreToolUse` hook

Add the hook to Claude Code settings. The example maps one Claude Code tool
name to the `run_sql` gate binding. Use absolute paths and the Python
interpreter that has Agentropy installed. [Claude Code hooks reference](https://code.claude.com/docs/en/hooks#pretooluse)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__workspace__run_sql",
        "hooks": [
          {
            "type": "command",
            "command": "python -m agentropy.claude_hook --config \"PATH_TO_GATE_JSON\" --principal coding-agent --tool-name mcp__workspace__run_sql --binding run_sql"
          }
        ]
      }
    ]
  }
}
```

`DENIED` returns `deny` and `HELD` returns `ask` to Claude Code. For `ALLOWED`,
Claude Code applies its ordinary permission checks. The adapter evaluates the
proposal without claiming a key or calling the effect. A prompt answered in
Claude Code controls that host's permission for the tool call. Gate approvals
use a signed challenge and their own authorization path. This hook is advisory
because the host still holds the tool credentials.

In shadow mode the hook records the gate's decision and leaves Claude Code's
permissions in control. Agentropy runs no effect. Claude Code still has its
own credentials and applies its ordinary permissions.

## Loopback service

Use a separate OS identity for the service so the caller can reach its loopback
endpoint and the service alone can reach the trusted gate files and write
credentials. Configure one high-entropy bearer token per identity. Generate
tokens with `secrets.token_urlsafe(32)` and record only each token's lowercase
SHA-256 hex digest in the service configuration. Associate an approver identity
with its Ed25519 key ID and put its public key in the binding's `approver_keys`.
Keep the approver's private key with that approver.

```json
{
  "gate_config": "gate.json",
  "port": 8765,
  "identities": {
    "CALLER_TOKEN_SHA256": {"principal": "coding-agent", "role": "caller"},
    "APPROVER_TOKEN_SHA256": {"principal": "dba", "role": "approver"}
  }
}
```

```console
python -m agentropy.service --config PATH_TO_SERVICE_JSON
```

Send requests to `127.0.0.1` on the configured port with the `Authorization`
header `Bearer TOKEN` and `Content-Type` of `application/json`.

| Method | Role | JSON body |
| --- | --- | --- |
| `POST /call` | `caller` | `{"tool": "run_sql", "args": {}}` |
| `POST /review` | `approver` | `{"challenge": "…"}` |
| `POST /approve` | `approver` | `{"tool": "run_sql", "key": "…", "approval": {}}` |

When `/call` returns `HELD`, give the challenge to the approver. The approver
uses `/review` to inspect the held request from the ledger, signs it with
`Agentropy.gate_sign_approval` using the tool, key, and challenge, and submits
the envelope as `approval`. The service checks the signer's key ID against the
bearer identity and the gate validates the signature and challenge. The caller
can then retry the same proposal. The service gets the caller identity from the
bearer token. Gate state and effect commands come from the service's
operator-owned configuration.

## Adapter checks

Set `AGENTROPY_BIN` to the built executable and run the fixture against synthetic
effects. Run from the repository root with the Python package installed. The
MCP check requires the optional SDK. Set `AGENTROPY_TEST_TCP=1` to send the
approval test requests over a loopback TCP connection.

```console
python -m unittest discover -s python/tests
```
