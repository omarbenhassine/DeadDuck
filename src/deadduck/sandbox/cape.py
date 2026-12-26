"""Talks to a CAPE sandbox over its web interface (API version 2).

What CAPE answers is not trusted. Reports and files go into the encrypted store unread, and are
analysed in workers like any other file. Only short answers about a task are read here.
"""

import http.client
import io
import ipaddress
import json
import re
import secrets
import ssl
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any, BinaryIO, cast
from urllib.parse import urlsplit

from deadduck.core.gate import Action, Permit
from deadduck.sandbox.settings import SandboxError, Settings

MB = 1024 * 1024
MAX_ANSWER = 4 * MB
MAX_TASKS = 5
WAIT = 60  # seconds for one answer
FINISHED = {"reported"}
FAILED = {"failed_analysis", "failed_processing", "failed_reporting", "banned"}
KNOWN = {"pending", "running", "distributed", "completed", "recovered"} | FINISHED | FAILED
UNSAFE = re.compile(r"[^A-Za-z0-9._ -]")


class LineError(SandboxError):
    """The connection failed. Asking again later can work."""


class Body(io.RawIOBase):
    """An answer with a limit, so that a broken sandbox cannot fill the disk."""

    def __init__(self, first: bytes, answer: http.client.HTTPResponse) -> None:
        self._first = first
        self._answer = answer

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if not self._first:
            self._first = _read(self._answer, len(buffer))
            if not self._first and self._answer.length:
                raise LineError("the connection to the sandbox broke in the middle of a file")
        size = min(len(buffer), len(self._first))
        buffer[:size], self._first = self._first[:size], self._first[size:]
        return size


class Cape:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def check(self) -> str:
        """The version of CAPE, if it answers."""
        data = self._json("GET", "/apiv2/cuckoo/status/").get("data")
        version = data.get("version") if isinstance(data, dict) else None
        if not isinstance(version, str):
            raise SandboxError("the sandbox does not answer like CAPE")
        return version[:50]

    def send(self, permit: Permit, name: str, size: int, chunks: Iterable[bytes]) -> list[int]:
        """Hand over a file and what to do with it. Returns CAPE's numbers for the work."""
        plan = permit.request.plan
        if permit.request.action != Action.DETONATE or plan["sandbox"] != self._settings.address:
            raise SandboxError("the permit is for something else")
        # CAPE follows its own setting if no route is given, so it is always given.
        fields = {
            "route": plan["route"],
            "timeout": plan["seconds"],
            "enforce_timeout": "1",
            "machine": plan.get("machine", ""),
        }
        edge = secrets.token_hex(16)
        head = "".join(
            f'--{edge}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'
            for key, value in fields.items()
            if value
        )
        head += (
            f'--{edge}\r\nContent-Disposition: form-data; name="file"; filename="{safe(name)}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        )
        begin, end = head.encode(), f"\r\n--{edge}--\r\n".encode()

        def body() -> Iterator[bytes]:
            yield begin
            yield from chunks
            yield end

        answer = self._json(
            "POST",
            "/apiv2/tasks/create/file/",
            body(),
            {
                "Content-Type": f"multipart/form-data; boundary={edge}",
                "Content-Length": str(len(begin) + size + len(end)),
            },
        )
        data = answer.get("data")
        tasks = data.get("task_ids") if isinstance(data, dict) else None
        if not isinstance(tasks, list) or not all(type(n) is int and n > 0 for n in tasks):
            raise SandboxError("the sandbox did not say which task it made")
        if not 0 < len(tasks) <= MAX_TASKS:
            raise SandboxError(f"the sandbox made {len(tasks)} tasks out of one file")
        try:
            for task in tasks:
                self._same_route(task, plan["route"])
        except SandboxError as error:
            raise SandboxError(f"{error}. {self._take_back(tasks)}") from None
        return tasks

    def _same_route(self, task: int, wanted: str) -> None:
        """Make sure that CAPE is going to use the approved network."""
        view = self._json("GET", f"/apiv2/tasks/view/{task}/").get("data")
        route = view.get("route") if isinstance(view, dict) else None
        if route != wanted:
            shown = str(route)[:50]
            raise SandboxError(f'the sandbox would use the network "{shown}" and not "{wanted}"')

    def _take_back(self, tasks: list[int]) -> str:
        left = []
        for task in tasks:
            try:
                self._json("GET", f"/apiv2/tasks/delete/{task}/")
            except SandboxError:
                left.append(str(task))
        if left:
            return f"STOP TASK {', '.join(left)} IN CAPE YOURSELF, because deleting it failed"
        # CAPE forgets a deleted task, but its source does not say that it stops the guest.
        return "The task was deleted. Look in CAPE whether it had already begun"

    def status(self, task: int) -> str:
        found = self._json("GET", f"/apiv2/tasks/status/{task}/").get("data")
        if found not in KNOWN:
            raise SandboxError("the sandbox gave a state that DeadDuck does not know")
        return cast(str, found)

    @contextmanager
    def report(self, task: int) -> Iterator[BinaryIO]:
        with self._ask("GET", f"/apiv2/tasks/get/report/{task}/json/") as answer:
            first = _read(answer, 64 * 1024)
            if len(first) < 64 * 1024 and (problem := _problem(_parsed(first))):
                raise SandboxError(f"the sandbox gave no report: {problem}")
            yield cast(BinaryIO, Body(first, answer))

    @contextmanager
    def files(self, task: int, what: str) -> Iterator[BinaryIO | None]:
        """``pcap``, ``payloadfiles`` or ``dropped``, or None if there are none."""
        with self._ask("GET", f"/apiv2/tasks/get/{what}/{task}/") as answer:
            if "json" in (answer.getheader("Content-Type") or ""):
                yield None
            else:
                yield cast(BinaryIO, Body(b"", answer))

    # Asking

    def _json(
        self,
        method: str,
        path: str,
        body: Iterable[bytes] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        with self._ask(method, path, body, headers) as answer:
            data = _read(answer, MAX_ANSWER + 1)
        if len(data) > MAX_ANSWER:
            raise SandboxError("the sandbox gave too long an answer")
        table = _parsed(data)
        if not isinstance(table, dict):
            raise SandboxError("the sandbox does not answer like CAPE")
        if problem := _problem(table):
            raise SandboxError(f"the sandbox says: {problem}")
        return table

    @contextmanager
    def _ask(
        self,
        method: str,
        path: str,
        body: Iterable[bytes] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Iterator[http.client.HTTPResponse]:
        line = self._connect()
        given = {"Accept": "*/*", **(headers or {})}
        if self._settings.token:
            given["Authorization"] = f"Token {self._settings.token}"
        try:
            try:
                line.request(method, path, body, given)
                answer = line.getresponse()
            except (OSError, http.client.HTTPException) as error:
                raise LineError(f"the connection to the sandbox broke ({_why(error)})") from None
            # Redirects are not followed: they could lead a sample somewhere else.
            if answer.status != 200:
                reasons = {401: "the token is wrong", 403: "the token is wrong", 429: "try later"}
                more = reasons.get(answer.status, "is the address right?")
                raise SandboxError(f"the sandbox answered with {answer.status} ({more})")
            yield answer
        finally:
            line.close()

    def _connect(self) -> http.client.HTTPConnection:
        parts = urlsplit(self._settings.address)
        host = parts.hostname or ""
        line: http.client.HTTPConnection
        try:
            if parts.scheme == "https":
                trusted = ssl.create_default_context(cafile=self._settings.certificate or None)
                line = http.client.HTTPSConnection(
                    host, parts.port or 443, timeout=WAIT, context=trusted
                )
            else:
                line = http.client.HTTPConnection(host, parts.port or 80, timeout=WAIT)
            line.connect()
            other = line.sock.getpeername()[0].partition("%")[0]
        except (OSError, http.client.HTTPException) as error:
            raise LineError(f"the sandbox cannot be reached ({_why(error)})") from None
        # Checked on the open connection, before anything is sent, so a name cannot lead astray.
        found = ipaddress.ip_address(other)
        if (getattr(found, "ipv4_mapped", None) or found).is_global:
            line.close()
            raise SandboxError(
                f"{host} is on the internet ({other}). DeadDuck sends samples only to a sandbox"
                " on your own network"
            )
        return line


def safe(name: str) -> str:
    """The end of a file's name, which can decide how CAPE opens it."""
    return UNSAFE.sub("_", name.replace("\\", "/").rpartition("/")[2])[-100:].strip() or "sample"


def _read(answer: http.client.HTTPResponse, size: int) -> bytes:
    try:
        return answer.read(size)
    except (OSError, http.client.HTTPException) as error:
        raise LineError(f"the connection to the sandbox broke ({_why(error)})") from None


def _why(error: Exception) -> str:
    return (getattr(error, "strerror", None) or str(error) or type(error).__name__)[:200]


def _parsed(data: bytes) -> Any:
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        return None


def _problem(table: Any) -> str:
    """CAPE reports a problem with the status 200, and in ``error_value`` or a list."""
    if not isinstance(table, dict) or not table.get("error"):
        return ""
    return str(table.get("error_value") or table["error"])[:300]
