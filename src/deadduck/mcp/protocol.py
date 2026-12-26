"""The Model Context Protocol over standard input and output, for tools only.

Each line is one JSON-RPC message. Revision 2026-07-28 has no handshake: every request says which
version it speaks. Programs that still begin with "initialize" are served as well.

This is written here, and not taken from a library, because it is small, and because the official
library would add a web server and many other packages to a tool that needs neither.
"""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from deadduck import __version__

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18")  # the newest first
LONGEST_LINE = 1024 * 1024
META = "io.modelcontextprotocol/"

PARSE_ERROR, INVALID_REQUEST, UNKNOWN_METHOD, INVALID_PARAMS = -32700, -32600, -32601, -32602
UNSUPPORTED_VERSION = -32022


class ToolError(Exception):
    """A tool cannot do what was asked. The AI gets to read why."""


class _RpcError(Exception):
    def __init__(self, code: int, message: str, data: object = None) -> None:
        super().__init__(message)
        self.answer = {"code": code, "message": message, **({"data": data} if data else {})}


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    run: Callable[..., Any]
    arguments: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)  # JSON Schemas
    optional: Sequence[str] = ()
    reads_only: bool = True

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": {name: dict(schema) for name, schema in self.arguments.items()},
                "required": [name for name in self.arguments if name not in self.optional],
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": self.reads_only,
                "destructiveHint": False,
                "openWorldHint": False,
            },
        }

    def check(self, given: Any) -> dict[str, Any]:
        """The arguments, if they fit. The few kinds of schema that the tools use are enough."""
        if not isinstance(given, dict):
            raise ToolError("the arguments must be an object")
        if unknown := [name for name in given if name not in self.arguments]:
            raise ToolError(f"unknown argument: {str(unknown[0])[:50]!a}")
        for name, schema in self.arguments.items():
            if name in given:
                if not _fits(given[name], schema):
                    raise ToolError(f"{name} does not fit: {json.dumps(dict(schema))}")
            elif name not in self.optional:
                raise ToolError(f"{name} is missing")
        return given


def _fits(value: object, schema: Mapping[str, Any]) -> bool:
    if schema["type"] == "integer":
        low, high = schema["minimum"], schema["maximum"]
        return type(value) is int and low <= value <= high
    if schema["type"] == "array":
        return (
            isinstance(value, list)
            and len(value) <= schema["maxItems"]
            and all(_fits(item, schema["items"]) for item in value)
        )
    return (
        isinstance(value, str)
        and len(value) <= schema.get("maxLength", 100)
        and value in schema.get("enum", (value,))
    )


class Server:
    def __init__(
        self, tools: Sequence[Tool], instructions: str, log: Callable[[str], None]
    ) -> None:
        self._tools = {tool.name: tool for tool in tools}
        self._instructions = instructions
        self._log = log
        self._legacy = False  # whether the client began with a handshake

    def serve(self, source: BinaryIO, target: BinaryIO) -> None:
        """Answer one message after the other, until the input ends."""
        while line := source.readline(LONGEST_LINE + 1):
            if len(line) > LONGEST_LINE:
                while line and not line.endswith(b"\n"):
                    line = source.readline(LONGEST_LINE)
                answer: Any = _refusal(None, _RpcError(PARSE_ERROR, "the message is too long"))
            else:
                answer = self.answer(line) if line.strip() else None
            if answer is not None:
                # ASCII only, so that nothing in a sample can end the line early.
                target.write(json.dumps(answer).encode("ascii") + b"\n")
                target.flush()

    def answer(self, line: bytes) -> dict[str, Any] | None:
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            return _refusal(None, _RpcError(PARSE_ERROR, "the message is not valid JSON"))
        number = message.get("id") if isinstance(message, dict) else None
        if type(number) not in (int, str):
            number = None
        try:
            if not isinstance(message, dict) or not isinstance(message.get("method"), str):
                raise _RpcError(INVALID_REQUEST, "the message is not a request")
            if "id" not in message:
                return None  # A notification. None of them needs anything here.
            if number is None:
                raise _RpcError(INVALID_REQUEST, "the id must be a number or a text")
            parameters = message.get("params", {})
            if not isinstance(parameters, dict):
                raise _RpcError(INVALID_PARAMS, "params must be an object")
            result = self._result(message["method"], parameters)
        except _RpcError as error:
            return _refusal(number, error)
        return {"jsonrpc": "2.0", "id": number, "result": result}

    def _result(self, method: str, parameters: dict[str, Any]) -> dict[str, Any]:
        meta = parameters.get("_meta")
        version = meta.get(f"{META}protocolVersion") if isinstance(meta, dict) else None
        if version is None:
            return self._legacy_result(method, parameters)
        if version != MODERN:
            raise _RpcError(
                UNSUPPORTED_VERSION,
                "Unsupported protocol version",
                {"supported": [MODERN], "requested": str(version)[:100]},
            )
        assert isinstance(meta, dict)  # noqa: S101 - it held the version
        if not isinstance(meta.get(f"{META}clientCapabilities"), dict):
            raise _RpcError(INVALID_PARAMS, f"_meta lacks {META}clientCapabilities")
        kept = {"ttlMs": 0, "cacheScope": "private"}
        match method:
            case "server/discover":
                result = {
                    "supportedVersions": [MODERN],
                    "capabilities": {"tools": {}},
                    "instructions": self._instructions,
                    **kept,
                }
            case "tools/list":
                result = {**self._list(), **kept}
            case "tools/call":
                result = self._call(parameters)
            case _:
                raise _RpcError(UNKNOWN_METHOD, "this server has only tools")
        return {"resultType": "complete", **result, "_meta": {f"{META}serverInfo": _identity()}}

    def _legacy_result(self, method: str, parameters: dict[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            self._legacy = True
            asked = parameters.get("protocolVersion")
            return {
                "protocolVersion": asked if asked in LEGACY else LEGACY[0],
                "capabilities": {"tools": {}},
                "serverInfo": _identity(),
                "instructions": self._instructions,
            }
        if not self._legacy:
            raise _RpcError(INVALID_PARAMS, f"_meta lacks {META}protocolVersion")
        match method:
            case "ping":
                return {}
            case "tools/list":
                return self._list()
            case "tools/call":
                return self._call(parameters)
        raise _RpcError(UNKNOWN_METHOD, "this server has only tools")

    def _list(self) -> dict[str, Any]:
        return {"tools": [tool.describe() for tool in self._tools.values()]}

    def _call(self, parameters: dict[str, Any]) -> dict[str, Any]:
        tool = self._tools.get(str(parameters.get("name")))
        if tool is None:
            raise _RpcError(INVALID_PARAMS, "there is no such tool")
        try:
            found = tool.run(**tool.check(parameters.get("arguments", {})))
        except ToolError as error:
            return {"content": [{"type": "text", "text": str(error)}], "isError": True}
        except Exception as error:  # One failed call must not end the server.
            self._log(f"{tool.name} failed: {type(error).__name__}: {error}")
            text = "DeadDuck could not do this. Its terminal output says why."
            return {"content": [{"type": "text", "text": text}], "isError": True}
        return {
            "content": [{"type": "text", "text": json.dumps(found)}],
            "structuredContent": found,
            "isError": False,
        }


def _identity() -> dict[str, str]:
    return {"name": "deadduck", "title": "DeadDuck", "version": __version__}


def _refusal(number: object, error: _RpcError) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": number, "error": error.answer}
