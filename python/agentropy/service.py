"""Serve Agentropy calls and authenticated approvals on loopback."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
from secrets import compare_digest

from . import Agentropy, AgentropyError, Object


_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
_TOKEN_HASH = re.compile(r"[a-f0-9]{64}")
_PRINCIPAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_MAX_REQUEST_BYTES = 1_048_576


@dataclass(frozen=True)
class Identity:
    principal: str
    role: str


class ServiceConfiguration:
    def __init__(self, path: Path) -> None:
        path = path.resolve()
        with path.open(encoding="utf-8") as file:
            data = json.load(file, object_pairs_hook=_unique_object)
        if not isinstance(data, dict):
            raise ValueError("Expected a service configuration object")
        gate_config = data.get("gate_config")
        if not isinstance(gate_config, str) or not gate_config:
            raise ValueError("Expected a non-empty gate_config path")
        self.gate_config = path.parent / gate_config

        port = data.get("port", 8765)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Expected a port between 1 and 65535")
        self.port = port

        identities = data.get("identities")
        if not isinstance(identities, dict) or not identities:
            raise ValueError("Expected a map of bearer token hashes to identities")
        self.identities = {}
        for token_hash, details in identities.items():
            if not _TOKEN_HASH.fullmatch(token_hash) or not isinstance(details, dict):
                raise ValueError("Expected a lowercase SHA-256 token hash and an identity object")
            principal, role = details.get("principal"), details.get("role")
            if not isinstance(principal, str) or not _PRINCIPAL.fullmatch(principal):
                raise ValueError("Expected a valid principal identifier")
            if role not in ("caller", "approver"):
                raise ValueError("Expected role caller or approver")
            self.identities[token_hash] = Identity(principal, role)

    def authenticate(self, authorization: str) -> Identity | None:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not _TOKEN.fullmatch(token):
            return None
        digest = sha256(token.encode("ascii")).hexdigest()
        identity = None
        for expected, candidate in self.identities.items():
            if compare_digest(expected, digest):
                identity = candidate
        return identity


def _unique_object(pairs: list[tuple[str, object]]) -> Object:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON number ({value})")


def _is_approver(envelope: Object, principal: str) -> bool:
    signatures = envelope.get("signatures")
    return (
        isinstance(signatures, list)
        and len(signatures) == 1
        and isinstance(signatures[0], dict)
        and signatures[0].get("keyid") == principal
    )


def _handler(gate: Agentropy, service: ServiceConfiguration) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, format: str, *args: object) -> None:
            pass

        def _respond(self, status: HTTPStatus, result: object) -> None:
            response = json.dumps(result, allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.send_header("Cache-Control", "no-store")
            if status == HTTPStatus.UNAUTHORIZED:
                self.send_header("WWW-Authenticate", "Bearer")
            self.end_headers()
            self.wfile.write(response)

        def _error(self, status: HTTPStatus, code: str) -> None:
            self._respond(status, {"error": {"code": code}})

        def _request(self) -> Object:
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or self.headers.get("Transfer-Encoding") is not None:
                raise ValueError("Expected one Content-Length header")
            length = int(lengths[0])
            if not 0 < length <= _MAX_REQUEST_BYTES:
                raise ValueError("Invalid request length")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("Incomplete request body")
            data = json.loads(
                body.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
            )
            if not isinstance(data, dict):
                raise ValueError("Expected a request object")
            return data

        def do_POST(self) -> None:
            role = {"/call": "caller", "/review": "approver", "/approve": "approver"}.get(self.path)
            if role is None:
                self._error(HTTPStatus.NOT_FOUND, "UNKNOWN_ROUTE")
                return
            authorization = self.headers.get_all("Authorization", [])
            identity = service.authenticate(authorization[0]) if len(authorization) == 1 else None
            if identity is None:
                self._error(HTTPStatus.UNAUTHORIZED, "INVALID_CREDENTIALS")
                return
            if identity.role != role:
                self._error(HTTPStatus.FORBIDDEN, "ROLE_REQUIRED")
                return
            if self.headers.get_content_type() != "application/json":
                self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "JSON_REQUIRED")
                return

            try:
                request = self._request()
                if self.path == "/review":
                    challenge = request.get("challenge")
                    if request.keys() != {"challenge"} or not isinstance(challenge, str):
                        raise ValueError("Expected an approval challenge")
                    result = gate.gate_review(config=service.gate_config, challenge=challenge)
                    self._respond(HTTPStatus.OK, result)
                    return
                tool = request.get("tool")
                if not isinstance(tool, str) or not _PRINCIPAL.fullmatch(tool):
                    raise ValueError("Expected a tool name")
                if role == "caller":
                    args = request.get("args")
                    if request.keys() != {"tool", "args"} or not isinstance(args, dict):
                        raise ValueError("Expected a call request")
                    result = gate.gate_call(
                        config=service.gate_config, tool=tool, principal=identity.principal,
                        args=args, isolate_replay=True,
                    )
                else:
                    key, envelope = request.get("key"), request.get("approval")
                    if (
                        request.keys() != {"tool", "key", "approval"}
                        or not isinstance(key, str)
                        or not isinstance(envelope, dict)
                    ):
                        raise ValueError("Expected an approval request")
                    if not _is_approver(envelope, identity.principal):
                        self._error(HTTPStatus.FORBIDDEN, "APPROVER_BINDING")
                        return
                    result = gate.gate_approve(
                        config=service.gate_config, tool=tool, key=key, approval=envelope
                    )
            except (ValueError, RecursionError):
                self._error(HTTPStatus.BAD_REQUEST, "INVALID_REQUEST")
                return
            except TimeoutError:
                self._error(HTTPStatus.REQUEST_TIMEOUT, "INCOMPLETE_REQUEST")
                return
            except AgentropyError as error:
                self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code)
                return
            self._respond(HTTPStatus.OK, result)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path, help="Trusted service configuration")
    parser.add_argument("--binary", help="Path to the Agentropy executable")
    options = parser.parse_args()
    service = ServiceConfiguration(options.config)
    gate = Agentropy(options.binary)
    gate.gate_validate(config=service.gate_config)
    with ThreadingHTTPServer(("127.0.0.1", service.port), _handler(gate, service)) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
