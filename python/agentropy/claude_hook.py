"""Use Agentropy decisions in a Claude Code PreToolUse command hook."""

import argparse
import json
import sys

from . import Agentropy, AgentropyError, Object


def _permission(permission: str, reason: str) -> Object:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": permission,
            "permissionDecisionReason": reason,
        }
    }


def evaluate_hook(
    gate: Agentropy,
    event: Object,
    *,
    config: str,
    principal: str,
    tool_name: str | None = None,
    binding: str | None = None,
) -> Object:
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("Expected a PreToolUse event")
    tool = event.get("tool_name")
    arguments = event.get("tool_input")
    if not isinstance(tool, str) or not tool or not isinstance(arguments, dict):
        raise ValueError("Expected a tool name and an object of arguments")
    if tool_name is not None and tool != tool_name:
        raise ValueError("Hook invoked for a different tool")

    decision = gate.gate_check(
        config=config, tool=binding or tool, principal=principal, args=arguments, advisory=True
    )
    status = decision.get("status")
    if status in ("ALLOWED", "SHADOW"):
        # The host still applies its own permission checks.
        return {}
    reason = decision.get("reason", "INVALID_RESPONSE")
    details = f"Agentropy returned {status} ({reason})."
    if status == "HELD":
        return _permission("ask", details)
    return _permission("deny", details)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="Path to the trusted gate configuration")
    parser.add_argument("--binary", help="Path to the Agentropy executable")
    parser.add_argument("--principal", required=True, help="Operator-configured local identity")
    parser.add_argument("--tool-name", help="Expected Claude Code tool name")
    parser.add_argument("--binding", help="Gate binding name for the expected tool")
    options = parser.parse_args()
    if options.binding is not None and options.tool_name is None:
        parser.error("--binding requires --tool-name")

    try:
        result = evaluate_hook(
            Agentropy(options.binary),
            json.load(sys.stdin.buffer),
            config=options.config,
            principal=options.principal,
            tool_name=options.tool_name,
            binding=options.binding,
        )
    except AgentropyError as error:
        result = _permission("deny", f"Agentropy could not check the tool ({error.code}).")
    except Exception:
        # Claude Code can continue after a hook process error. Return a denial instead.
        result = _permission("deny", "Agentropy could not check this PreToolUse event.")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
