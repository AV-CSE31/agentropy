"""A Python client for the self-contained Agentropy executable."""

from collections.abc import Sequence
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any


__all__ = ["Agentropy", "AgentropyError"]

Object = dict[str, Any]
PathLike = str | os.PathLike[str]


class AgentropyError(RuntimeError):
    """An executable, transport, or protocol failure with a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class Agentropy:
    """Invoke a local Agentropy executable through its JSON protocol."""

    def __init__(self, binary: PathLike | None = None, *, timeout: float = 30) -> None:
        requested = os.fspath(binary) if binary is not None else os.environ.get(
            "AGENTROPY_BIN", "agentropy"
        )
        executable = shutil.which(requested)
        if executable is None:
            raise AgentropyError("BINARY_NOT_FOUND", "Set AGENTROPY_BIN to an Agentropy executable")
        self._binary = Path(executable).resolve()
        self._timeout = timeout

    def generate_key(self, key_id: str) -> dict[str, Any]:
        """Generate a key pair. Keep the private key in trusted storage."""
        return self._call("keygen", {"id": key_id})

    def sign_evidence(
        self,
        *,
        signer: Object,
        action: Object,
        snapshot: Object,
        name: str,
        claims: Object,
    ) -> dict[str, Any]:
        """Sign evidence as its trusted issuer and bind it to an action and snapshot."""
        return self._call(
            "evidence",
            {
                "signer": signer,
                "action": action,
                "snapshot": snapshot,
                "name": name,
                "claims": claims,
            },
        )

    def authorize(
        self,
        *,
        config: PathLike,
        action: Object,
        evidence: Sequence[Object] = (),
        ttl_seconds: int = 60,
    ) -> dict[str, Any]:
        """Evaluate a proposal against trusted executor configuration."""
        return self._call(
            "authorize",
            {"action": action, "evidence": list(evidence), "ttl_seconds": ttl_seconds},
            config=config,
        )

    def execute(self, *, config: PathLike, action: Object, permit: Object) -> dict[str, Any]:
        """Redeem a permit through the configured executor or recover its receipt."""
        return self._call("execute", {"action": action, "permit": permit}, config=config)

    def revoke(self, *, config: PathLike, permit: Object) -> dict[str, Any]:
        """Revoke an unused signed permit."""
        return self._call("revoke", {"permit": permit}, config=config)

    def verify(
        self,
        *,
        action: Object,
        snapshot: Object,
        evidence: Sequence[Object],
        permit: Object,
        receipt: Object | None,
        trust: Object,
    ) -> dict[str, Any]:
        """Verify an execution offline with public keys and the original evidence."""
        return self._call(
            "verify",
            {
                "action": action,
                "snapshot": snapshot,
                "evidence": list(evidence),
                "permit": permit,
                "receipt": receipt,
                "trust": trust,
            },
        )

    def gate_call(
        self, *, config: PathLike, tool: str, principal: str, args: Object,
        isolate_replay: bool = False,
    ) -> dict[str, Any]:
        """Check a proposed tool call and, if every required check passes, run it once.

        A shadow binding evaluates and records its decision without execution.
        """
        request = {"tool": tool, "principal": principal, "args": args}
        if isolate_replay:
            request["isolate_replay"] = True
        return self._call("gate", request, config=config)

    def gate_check(
        self, *, config: PathLike, tool: str, principal: str, args: Object,
        advisory: bool = False,
        isolate_replay: bool = False,
    ) -> dict[str, Any]:
        """Evaluate a proposal and reserve a fresh execution unless in advisory mode."""
        return self._call("gate-check", {
            "tool": tool, "principal": principal, "args": args,
            "advisory": advisory, "isolate_replay": isolate_replay,
        }, config=config)

    def gate_confirm(self, *, config: PathLike, intent: str, effect: str) -> dict[str, Any]:
        """Confirm a trusted executor result through the configured observer."""
        return self._call("gate-confirm", {"intent": intent, "effect": effect}, config=config)

    def gate_sign_approval(
        self, *, signer: Object, tool: str, key: str, challenge: str,
    ) -> dict[str, Any]:
        """Sign a pending review challenge with the approver's private key."""
        return self._call(
            "gate-sign-approval",
            {"signer": signer, "tool": tool, "key": key, "challenge": challenge},
        )

    def gate_approve(
        self, *, config: PathLike, tool: str, key: str, approval: Object,
    ) -> bool:
        """Submit an approver's signed authorization for one pending review."""
        return self._call(
            "gate-approve", {"tool": tool, "key": key, "approval": approval}, config=config,
        )["approved"]

    def gate_review(self, *, config: PathLike, challenge: str) -> dict[str, Any]:
        """Read a pending request for an authorized approver."""
        return self._call("gate-review", {"challenge": challenge}, config=config)

    def gate_validate(self, *, config: PathLike) -> dict[str, Any]:
        """Load binding configuration and validate policy entry points."""
        return self._call("gate-validate", {}, config=config)

    def gate_decision_log(
        self, *, config: PathLike, after: int = 0, limit: int = 25,
    ) -> dict[str, Any]:
        """Read a page of recorded preflight decisions."""
        return self._call("gate-decision-log", {"after": after, "limit": limit}, config=config)


    def gate_release(self, *, config: PathLike, tool: str, key: str) -> dict[str, Any]:
        """Free a key stuck in UNKNOWN after establishing that its effect did not happen."""
        return self._call("gate-release", {"tool": tool, "key": key}, config=config)

    def gate_verify(
        self, *, receipt: Object, receipt_keys: Object, tool: str, args: Object
    ) -> dict[str, Any]:
        """Authenticate an action receipt offline and return its signed record."""
        return self._call(
            "gate-verify",
            {"receipt": receipt, "receipt_keys": receipt_keys, "tool": tool, "args": args},
        )

    def _call(
        self, command: str, request: Object, *, config: PathLike | None = None
    ) -> dict[str, Any]:
        args = [str(self._binary), command]
        if config is not None:
            args.extend(["--config", str(Path(config).resolve())])

        try:
            payload = json.dumps(request, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as error:
            raise AgentropyError("INVALID_JSON", "Request must contain JSON values") from error
        try:
            response = subprocess.run(
                args,
                input=payload,
                encoding="utf-8",
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise AgentropyError("TIMEOUT", f"Agentropy {command} timed out") from error
        except OSError as error:
            raise AgentropyError("EXECUTABLE_FAILED", f"Could not start Agentropy {command}") from error
        except UnicodeDecodeError as error:
            raise AgentropyError("INVALID_RESPONSE", "Agentropy returned invalid UTF-8") from error

        try:
            result = json.loads(response.stdout or response.stderr)
        except ValueError as error:
            raise AgentropyError(
                "INVALID_RESPONSE", f"Agentropy {command} did not return JSON"
            ) from error
        if not isinstance(result, dict):
            raise AgentropyError("INVALID_RESPONSE", f"Agentropy {command} did not return an object")
        if response.returncode:
            details = result.get("error", result)
            if isinstance(details, dict):
                code = details.get("code")
                message = details.get("message")
                if isinstance(code, str) and isinstance(message, str):
                    raise AgentropyError(code, message)
            raise AgentropyError(
                "EXECUTABLE_FAILED", f"Agentropy {command} exited with status {response.returncode}"
            )
        return result
