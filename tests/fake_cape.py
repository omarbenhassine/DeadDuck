"""An imitation of CAPE's web interface. It answers as CAPE's own source says, and runs nothing."""

import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

TOKEN = "secret-token"  # noqa: S105


class FakeCape:
    def __init__(self) -> None:
        self.address = ""
        self.files: list[tuple[str, bytes]] = []
        self.fields: list[dict[str, str]] = []
        self.asked: list[str] = []
        self.states = ["pending", "running", "completed", "reported"]
        self.answers: dict[str, tuple[int, str, bytes]] = {}  # by the start of the path
        self.route: str | None = None  # another one than asked for
        self.cut = False  # break off in the middle of files

    def answer(self, method: str, path: str) -> tuple[int, str, bytes]:
        self.asked.append(f"{method} {path}")
        for start, given in self.answers.items():
            if path.startswith(start):
                return given
        path = path.removeprefix("/apiv2/")
        if path == "cuckoo/status/":
            return self.say({"error": [], "data": {"version": "2.4-CAPE"}})
        if path == "tasks/create/file/":
            return self.say({"error": [], "data": {"task_ids": [7]}, "errors": []})
        if path == "tasks/view/7/":
            route = self.route or self.fields[-1].get("route")
            return self.say({"error": False, "data": {"id": 7, "route": route}})
        if path == "tasks/delete/7/":
            return self.say({"data": "Task(s) ID(s) 7 has been deleted"})
        if path == "tasks/status/7/":
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            return self.say({"error": False, "data": state})
        return self.say({"error": True, "error_value": "Nothing here"})

    def say(self, table: Any) -> tuple[int, str, bytes]:
        return 200, "application/json", json.dumps(table).encode()

    def take(self, kind: str, body: bytes) -> None:
        edge = re.search(r"boundary=(\w+)", kind)
        assert edge
        fields = {}
        for part in body.split(b"--" + edge[1].encode())[1:-1]:
            head, _, content = part.partition(b"\r\n\r\n")
            name = re.search(rb'name="(\w+)"(?:; filename="([^"]*)")?', head)
            assert name
            content = content.removesuffix(b"\r\n")
            if name[2] is None:
                fields[name[1].decode()] = content.decode()
            else:
                self.files.append((name[2].decode(), content))
        self.fields.append(fields)


@contextmanager
def fake_cape() -> Iterator[FakeCape]:
    fake = FakeCape()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.headers["Authorization"] != f"Token {TOKEN}":
                self.send_response(401)
                self.end_headers()
                return
            if self.command == "POST":
                body = self.rfile.read(int(self.headers["Content-Length"]))
                fake.take(self.headers["Content-Type"], body)
            status, kind, content = fake.answer(self.command, self.path)
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(content)))
            if status == 302:
                self.send_header("Location", f"{fake.address}/elsewhere")
            self.end_headers()
            self.wfile.write(content[: len(content) // 2] if fake.cut else content)

        do_POST = do_GET

        def log_message(self, *_: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    fake.address = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, args=[0.02])
    thread.start()
    try:
        yield fake
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
