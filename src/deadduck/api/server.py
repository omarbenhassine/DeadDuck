"""The web server for one analyst on one computer. For a team, see deadduck.api.team.

Other websites, other programs and other users must not get in. So it listens only on this
computer, and every request for data must carry a secret token. A page from elsewhere cannot read
that token, and there is no cookie that a browser would send along by itself. Requests that name
another host or come from another site are refused as well.
"""

import base64
import hashlib
import json
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Any, BinaryIO, cast

from deadduck.api.service import MB, Problem, Request, Saved, Service
from deadduck.api.work import Line, Opener
from deadduck.core import report
from deadduck.core.database import DatabaseError
from deadduck.core.model import User
from deadduck.core.schedule import CaseBusyError, CaseLimits
from deadduck.core.store import StoreError, TooLargeError
from deadduck.core.trouble import in_plain_words
from deadduck.core.worker import WorkerError

HOST = "127.0.0.1"
MAX_BODY = CaseLimits().total_mb * MB + MB
CODE_SECONDS = 120
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".webp": "image/webp",
    ".woff2": "font/woff2",
}
_REPORT_STYLE = base64.b64encode(hashlib.sha256(report.STYLE.encode()).digest()).decode()
HEADERS = {
    # The page may use only its own files. A report is shown in a frame that has no scripts.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self';"
        " font-src 'self';"
        f" style-src 'self' 'sha256-{_REPORT_STYLE}'; frame-src blob:; base-uri 'none';"
        " form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script';"
        " trusted-types 'none'"
    ),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}
NOT_BUILT = (
    b"<!doctype html><title>DeadDuck</title><p>The web interface is not built. In the source"
    b" folder, run: npm --prefix gui ci, then npm --prefix gui run build\n"
)
STATUS: list[tuple[type[Exception], int]] = [
    (CaseBusyError, 409),
    (TooLargeError, 413),
    (StoreError, 500),
    (DatabaseError, 500),
    (WorkerError, 503),
    (sqlite3.Error, 500),
    (OSError, 500),
]


def load_site(folder: Traversable | None = None) -> dict[str, tuple[str, bytes]]:
    """The files of the interface by address, all read at the start. Nothing else is served."""
    folder = folder or files("deadduck.api") / "site"
    site = {"/": (TYPES[".html"], NOT_BUILT)}

    def add(place: Traversable, address: str) -> None:
        for item in place.iterdir():
            if item.is_dir():
                add(item, f"{address}{item.name}/")
            elif kind := TYPES.get("." + item.name.rpartition(".")[2]):
                site[address + item.name] = (kind, item.read_bytes())

    if folder.is_dir():
        add(folder, "/")
        site["/"] = site.pop("/index.html", site["/"])
    return site


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = True

    def __init__(self, opener: Opener, port: int = 0, host: str = HOST) -> None:
        self.token = secrets.token_urlsafe(32)
        self._code = secrets.token_urlsafe(32)
        self._code_ends = time.monotonic() + CODE_SECONDS
        self._code_lock = threading.Lock()
        self.site = load_site()
        with opener():
            pass  # Creates or upgrades what is needed, before several requests need it at once.
        self.line = Line(opener)
        self.service = Service(opener, self.line)
        super().__init__((host, port), Handler)
        self.hosts = {f"{name}:{self.server_port}" for name in (HOST, "localhost")}
        self.origins = {f"http://{host}" for host in self.hosts}

    def session(self, method: str, path: str, request: Request, address: str) -> Any:
        """Answer the requests that need no token, as they hand one out. None for all others."""
        if (method, path) == ("POST", "/session"):
            return {"token": self.exchange(request.json().get("code"))}
        return None

    def user(self, token: str) -> User | None:
        """Whose token this is: nobody's in particular, as there is only one analyst."""
        if not secrets.compare_digest(token.encode(errors="replace"), self.token.encode()):
            raise Problem(401, "Open DeadDuck with the address that the terminal shows.")
        return None

    def client(self, handler: BaseHTTPRequestHandler) -> str:
        """The address that a request comes from."""
        return str(handler.client_address[0])

    @property
    def headers(self) -> dict[str, str]:
        return HEADERS

    def address(self) -> str:
        """Where the interface is. The part after # stays in the browser and is never sent."""
        return f"http://{HOST}:{self.server_port}/#token={self.token}"

    def first_address(self) -> str:
        """For opening a browser, whose start other users of this computer can see.

        The code in it works once and for a short time.
        """
        return f"http://{HOST}:{self.server_port}/#code={self._code}"

    def exchange(self, code: object) -> str:
        """The token for the code of ``first_address``."""
        with self._code_lock:
            right = isinstance(code, str) and secrets.compare_digest(
                code.encode(errors="replace"), self._code.encode()
            )
            if not right or not self._code or time.monotonic() > self._code_ends:
                raise Problem(403, "This link was used before. Use the address in the terminal.")
            self._code = ""
        return self.token

    def server_close(self) -> None:
        super().server_close()
        self.line.close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A browser that closes a connection early is no reason to print anything."""
        error = sys.exc_info()[1]
        if not isinstance(error, (ConnectionError, TimeoutError)):
            print(f"deadduck: a request failed: {type(error).__name__}", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "DeadDuck"
    sys_version = ""
    timeout = 60  # seconds without a byte

    def setup(self) -> None:
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    @property
    def desk(self) -> Server:
        return cast(Server, self.server)

    def log_message(self, format: str, *args: Any) -> None:
        """Nothing is logged: addresses can name samples."""

    def do_GET(self) -> None:
        self._answer(self._handle)

    do_POST = do_PUT = do_DELETE = do_GET

    def _answer(self, handle: Callable[[], None]) -> None:
        self._sent = False
        try:
            handle()
        except Problem as problem:
            self._refuse(problem.status, problem.message, problem.more)
        except (ConnectionError, TimeoutError):
            raise
        except Exception as error:
            for kind, status in STATUS:
                if isinstance(error, kind):
                    return self._refuse(status, in_plain_words(error))
            self._refuse(500, f"DeadDuck failed: {type(error).__name__}")
        return None

    def _refuse(self, status: int, message: str, more: Mapping[str, Any] = {}) -> None:
        if self._sent:
            self.close_connection = True
            return
        # What is left of the request was not read, so this connection cannot be used again.
        self.close_connection = True
        self._send(status, "application/json", json.dumps({**more, "error": message}).encode())

    def _handle(self) -> None:
        self._check_origin()
        length = self._length()
        parts = urllib.parse.urlsplit(self.path)
        if not parts.path.startswith("/api/"):
            if self.command != "GET":
                raise Problem(405, "not possible here")
            if parts.path not in self.desk.site:
                raise Problem(404, "there is nothing here")
            kind, content = self.desk.site[parts.path]
            self._send(200, kind, content)
            return
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        body = _Body(self.rfile, length)
        request = Request(query, cast(BinaryIO, body), length)
        path = parts.path.removeprefix("/api")
        answer = self.desk.session(self.command, path, request, self.desk.client(self))
        if answer is None:
            kind, _, token = self.headers.get("Authorization", "").partition(" ")
            user = self.desk.user(token if kind == "Bearer" else "")
            answer = self.desk.service.answer(self.command, path, request, user)
        if body.left:
            self.close_connection = True
        if isinstance(answer, Saved):
            name = {"Content-Disposition": f'attachment; filename="{answer.name}"'}
            self._send(200, "application/octet-stream", answer.content, name)
        else:
            self._send(200, "application/json", json.dumps(answer).encode())

    def _check_origin(self) -> None:
        # A website can make its own name lead to this computer, but not change this header.
        if self.headers.get_all("Host", []) != [self.headers.get("Host")] or (
            self.headers["Host"] not in self.desk.hosts
        ):
            raise Problem(403, "this server answers only to its own address")
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.desk.origins:
            raise Problem(403, "requests from other websites are refused")
        if self.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
            raise Problem(403, "requests from other websites are refused")

    def _length(self) -> int:
        lengths = self.headers.get_all("Content-Length", [])
        if "Transfer-Encoding" in self.headers or len(lengths) > 1:
            raise Problem(400, "the request must say once how long it is")
        text = lengths[0] if lengths else "0"
        if not (text.isascii() and text.isdigit() and len(text) < 16):
            raise Problem(400, "the request must say how long it is")
        if int(text) > MAX_BODY:
            raise Problem(413, f"the upload is larger than {MAX_BODY // MB} MB")
        return int(text)

    def _send(
        self, status: int, kind: str, content: bytes, more: dict[str, str] | None = None
    ) -> None:
        self._sent = True
        self.send_response(status)
        for name, value in {**self.desk.headers, **(more or {})}.items():
            self.send_header(name, value)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(content)


class _Body:
    """The body of a request, which ends where it says and not when the connection does."""

    def __init__(self, source: Any, length: int) -> None:
        self._source = source
        self.left = length

    def read(self, size: int = -1) -> bytes:
        return self._take(self._source.read(self.left if size < 0 else min(size, self.left)))

    def readline(self, size: int = -1) -> bytes:
        return self._take(self._source.readline(self.left if size < 0 else min(size, self.left)))

    def _take(self, data: bytes) -> bytes:
        self.left -= len(data)
        return data
