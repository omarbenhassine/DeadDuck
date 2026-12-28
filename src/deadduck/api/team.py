"""The web server for a team, which other computers can reach.

Everybody signs in with an account of their own, and each request is checked for what that account
may do (see deadduck.api.service). The connection is always encrypted: by this server, or by a
reverse proxy on the same computer, and then this server listens only to that computer.
"""

import ipaddress
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, NoReturn

from deadduck.api.server import Server
from deadduck.api.service import Problem, Request
from deadduck.api.work import Opener
from deadduck.core.model import User
from deadduck.core.team import NAME, BusyError, DeniedError, Team, TeamError, Throttle

MAX_CONNECTIONS = 256
HANDSHAKE = 10  # seconds


def network(address: str) -> str:
    """What wrong passwords are counted for. Whoever has one IPv6 address has a whole /64."""
    try:
        found = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return "unknown"
    if isinstance(found, ipaddress.IPv6Address):
        if found.ipv4_mapped:
            return str(found.ipv4_mapped)
        return str(ipaddress.ip_network((found, 64), strict=False))
    return str(found)


def encryption(certificate: Path, key: Path) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    def no_question() -> NoReturn:
        raise ValueError("the key has a password. Take one without, and protect the file")

    for file in (certificate, key):
        file.open("rb").close()  # says which one is missing or cannot be read
    try:
        context.load_cert_chain(certificate, key, no_question)
    except ssl.SSLError:
        raise ValueError(
            f"{certificate} and {key} are not a certificate and its key, both as PEM"
        ) from None
    return context


class TeamServer(Server):
    """``name`` is what people type after https://, with the port if it is not the usual one.

    Without ``context`` a proxy must do the encryption, and only this computer can connect.
    """

    def __init__(
        self, opener: Opener, name: str, host: str, port: int, context: ssl.SSLContext | None
    ) -> None:
        if context is None and not ipaddress.ip_address(host).is_loopback:
            raise ValueError("without a certificate, only this computer may connect")
        self._opener = opener
        self._context = context
        self._throttle = Throttle()
        self._places = threading.BoundedSemaphore(MAX_CONNECTIONS)
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__(opener, port, host)
        self.name = name.lower()
        self.hosts = {self.name}
        self.origins = {f"https://{self.name}"}

    def address(self) -> str:
        return f"https://{self.name}/"

    # Connections

    def verify_request(self, request: Any, client_address: Any) -> bool:
        """Take no more than there are places. The browser tries again."""
        return self._places.acquire(blocking=False)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._places.release()

    def finish_request(self, request: Any, client_address: Any) -> None:
        if self._context is None:
            return super().finish_request(request, client_address)
        # In the thread of this connection, so that a slow one holds nobody else up.
        request.settimeout(HANDSHAKE)
        try:
            secure = self._context.wrap_socket(request, server_side=True)
        except OSError:  # somebody who does not speak TLS, or gave up
            return None
        with secure:
            return super().finish_request(secure, client_address)

    def client(self, handler: BaseHTTPRequestHandler) -> str:
        if self._context is None:
            # The proxy adds the last one. Those before it could be made up.
            return handler.headers.get("X-Forwarded-For", "").rpartition(",")[2].strip()
        return super().client(handler)

    # Who is asking

    def session(self, method: str, path: str, request: Request, address: str) -> Any:
        if (method, path) == ("POST", "/session"):
            return self._sign_in(request.json(), address)
        if (method, path) == ("DELETE", "/session"):
            with self._opener() as workspace:
                Team(workspace.db).sign_out(_text(request.json(), "token"))
            return {}
        if (method, path) == ("PUT", "/password"):
            return self._sign_in(request.json(), address)
        return None

    def _sign_in(self, asked: dict[str, Any], address: str) -> Any:
        """With a name and a password, which can be changed too, or with a code and a new one."""
        place = network(address)
        name, code, new = _text(asked, "name"), _text(asked, "code"), asked.get("new")
        with self._opener() as workspace:
            team = Team(workspace.db, self._throttle)
            try:
                if code:
                    user, token = team.join(code, new, place)
                    done = "chose a password"
                elif new is None:
                    user, token = team.sign_in(name, _text(asked, "password"), place)
                    done = "signed in"
                else:
                    user, token = team.change_password(name, _text(asked, "password"), new, place)
                    done = "changed the password"
            except DeniedError as error:
                # Only what can be a name, or somebody could write what they like in the journal.
                known = f" as {name.lower()}" if NAME.fullmatch(name.lower()) and not code else ""
                workspace.db.note(f"somebody at {place}", f"could not sign in{known}")
                raise Problem(403, str(error)) from None
            except BusyError as error:
                raise Problem(429, str(error)) from None
            except TeamError as error:
                raise Problem(400, str(error)) from None
            workspace.db.note(user.name, f"{done} from {place}")
        return {"token": token}

    def user(self, token: str) -> User:
        with self._opener() as workspace:
            try:
                return Team(workspace.db).who(token)
            except DeniedError as error:
                raise Problem(401, str(error), team=True) from None


def _text(asked: dict[str, Any], name: str) -> str:
    value = asked.get(name, "")
    if not isinstance(value, str) or len(value) > 1000:
        raise Problem(400, f"{name} must be a text")
    return value
