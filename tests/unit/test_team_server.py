"""The team server: over an encrypted connection, and behind a proxy."""

import http.client
import json
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from deadduck.api import team as server_module
from deadduck.api.team import TeamServer, encryption, network
from deadduck.cli import main as cli
from deadduck.core import team as module
from deadduck.core.analyse import Analyser
from deadduck.core.model import Role
from deadduck.core.team import PER_ADDRESS, Team
from deadduck.core.workspace import Workspace

from .test_api import packed
from .test_cli import Desk, desk
from .test_schedule import ALL, FakeAnalyser

__all__ = ["desk"]

NAME = "deadduck.example"
GOOD = "correct horse battery"


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "COST", 2)


@pytest.fixture(scope="session")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A folder with cert.pem and key.pem, made for these tests."""
    folder = tmp_path_factory.mktemp("certificate")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)])
    now = datetime.now(UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (folder / "cert.pem").write_bytes(made.public_bytes(serialization.Encoding.PEM))
    for file, lock in (
        ("key.pem", serialization.NoEncryption()),
        ("locked.pem", serialization.BestAvailableEncryption(b"secret")),
    ):
        (folder / file).write_bytes(
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, lock)
        )
    return folder


class Office:
    def __init__(self, home: Path, certificate: Path | None) -> None:
        self.home = home
        self.certificate = certificate
        context = (
            encryption(certificate / "cert.pem", certificate / "key.pem") if certificate else None
        )
        self.server = TeamServer(self.open, NAME, "127.0.0.1", 0, context)
        self.thread = threading.Thread(target=self.server.serve_forever, args=[0.01])
        self.thread.start()
        with self.open() as workspace:
            team = Team(workspace.db)
            self.codes = {
                name: team.add(name, role)[1]
                for name, role in (
                    ("alice", Role.ANALYST),
                    ("bob", Role.ANALYST),
                    ("rita", Role.READER),
                )
            }

    def open(self) -> Workspace:
        workspace = Workspace(self.home, ALL)
        workspace.analyser = cast(Analyser, FakeAnalyser(workspace.store))
        return workspace

    def connect(self) -> socket.socket:
        plain = socket.create_connection(("127.0.0.1", self.server.server_port), 10)
        if self.certificate is None:
            return plain
        context = ssl.create_default_context(cafile=self.certificate / "cert.pem")
        return context.wrap_socket(plain, server_hostname=NAME)

    def raw(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        token: str = "",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(NAME)
        connection.sock = self.connect()
        given = {"Host": NAME, "Authorization": f"Bearer {token}", **(headers or {})}
        try:
            connection.request(method, path, body, given)
            answer = connection.getresponse()
            return answer.status, dict(answer.getheaders()), answer.read()
        finally:
            connection.close()

    def ask(
        self, token: str, method: str, path: str, asked: object = None, **headers: str
    ) -> tuple[int, Any]:
        body = b"" if asked is None else json.dumps(asked).encode()
        named = {name.replace("_", "-"): value for name, value in headers.items()}
        status, _, content = self.raw(method, f"/api{path}", body, token, named)
        return status, json.loads(content)

    def join(self, name: str) -> str:
        status, answer = self.ask("", "POST", "/session", {"code": self.codes[name], "new": GOOD})
        assert status == 200, answer
        return str(answer["token"])

    def journal(self) -> list[str]:
        with self.open() as workspace:
            return [f"{entry.who}: {entry.what}" for entry in workspace.db.journal(1000)]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def office(tmp_path: Path, certificate: Path) -> Iterator[Office]:
    made = Office(tmp_path / "home", certificate)
    yield made
    made.close()


@pytest.fixture
def behind(tmp_path: Path) -> Iterator[Office]:
    made = Office(tmp_path / "home", None)
    yield made
    made.close()


def test_nothing_without_signing_in(office: Office) -> None:
    for route in office.server.service.routes:
        path = route.path.replace(r"(?P<case>\d{1,9})", "1")
        for token in ("", "wrong", office.codes["alice"], office.server.token):
            status, answer = office.ask(token, route.method, path)
            assert (status, answer) == (401, {"error": "Sign in again.", "team": True})
    status, _ = office.ask("", "POST", "/session", {"code": office.server.first_address()})
    assert status == 403  # the code of the server for one analyst has no meaning here
    assert office.raw("GET", "/")[0] == 200  # the page to sign in on


def test_two_people_over_the_network(office: Office) -> None:
    alice, bob = office.join("alice"), office.join("bob")
    assert office.ask(alice, "GET", "/me")[1] == {"name": "alice", "role": "analyst"}
    status, _, content = office.raw("POST", "/api/cases", packed([("a.txt", b"text")]), alice, {})
    assert status == 200
    case = json.loads(content)["id"]
    assert office.ask(bob, "GET", f"/cases/{case}")[0] == 404
    asked = {"name": "bob", "access": "reader"}
    assert office.ask(alice, "PUT", f"/cases/{case}/members", asked)[0] == 200
    assert office.ask(bob, "GET", f"/cases/{case}")[1]["access"] == "reader"
    assert office.ask(bob, "DELETE", f"/cases/{case}")[0] == 403


def test_signing_in_and_out(office: Office) -> None:
    first = office.join("alice")
    right = {"name": "Alice", "password": GOOD}
    status, answer = office.ask("", "POST", "/session", right)
    assert status == 200
    second = answer["token"]
    assert office.ask("", "DELETE", "/session", {"token": first}) == (200, {})
    assert office.ask(first, "GET", "/me")[0] == 401
    assert office.ask(second, "GET", "/me")[0] == 200
    status, answer = office.ask("", "PUT", "/password", {**right, "new": "too short"})
    assert (status, "between 15" in answer["error"]) == (400, True)
    status, answer = office.ask("", "PUT", "/password", {**right, "new": "another good password"})
    assert status == 200
    assert office.ask(second, "GET", "/me")[0] == 401  # every other session ended
    assert office.ask(answer["token"], "GET", "/me")[0] == 200
    assert office.ask("", "POST", "/session", right)[0] == 403
    journal = office.journal()
    assert "alice: chose a password from 127.0.0.1" in journal
    assert "alice: changed the password from 127.0.0.1" in journal
    assert "somebody at 127.0.0.1: could not sign in as alice" in journal


def test_the_same_answer_for_every_wrong_name(office: Office) -> None:
    office.join("alice")
    told = [
        office.ask("", method, path, {"name": name, "password": "wrong", **more})
        for name in ("alice", "nobody", "bob", "\x1b[2J", "x" * 900)
        for method, path, more in (
            ("POST", "/session", {}),
            ("PUT", "/password", {"new": "another good password"}),
        )
    ]
    assert told == [(403, {"error": "the name or the password is wrong"})] * 10
    assert "\x1b" not in "".join(office.journal())


@pytest.mark.parametrize(
    "asked", [{"name": 5}, {"password": []}, {"code": {}}, {"name": "x" * 2000}]
)
def test_strange_sign_ins(office: Office, asked: object) -> None:
    assert office.ask("", "POST", "/session", asked)[0] == 400


def test_too_many_guesses(office: Office) -> None:
    office.join("alice")
    wrong = {"name": "alice", "password": "wrong"}
    for _ in range(PER_ADDRESS):
        assert office.ask("", "POST", "/session", wrong)[0] == 403
    assert office.ask("", "POST", "/session", {"name": "alice", "password": GOOD})[0] == 429
    before = office.journal()
    office.ask("", "POST", "/session", wrong)
    assert office.journal() == before  # nobody can fill the disk with these


@pytest.mark.parametrize(
    "headers",
    [
        {"Host": "evil.example"},
        {"Host": f"{NAME}:444"},
        {"Origin": f"http://{NAME}"},
        {"Origin": "https://evil.example"},
        {"Sec-Fetch-Site": "cross-site"},
    ],
)
def test_other_websites_are_refused(office: Office, headers: dict[str, str]) -> None:
    token = office.join("alice")
    assert office.raw("GET", "/api/me", b"", token, headers)[0] == 403
    assert office.raw("GET", "/api/me", b"", token, {"Origin": f"https://{NAME}"})[0] == 200


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")
def test_the_connection_must_be_encrypted(office: Office) -> None:
    with socket.create_connection(("127.0.0.1", office.server.server_port), 10) as plain:
        plain.sendall(f"GET / HTTP/1.1\r\nHost: {NAME}\r\n\r\n".encode())
        with suppress(ConnectionError):
            assert b"HTTP/" not in plain.recv(1000)
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
    old.set_ciphers("ALL:@SECLEVEL=0")
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
    with (
        socket.create_connection(("127.0.0.1", office.server.server_port), 10) as plain,
        pytest.raises(OSError),
    ):
        old.wrap_socket(plain)
    assert office.raw("GET", "/")[0] == 200


def test_a_silent_connection_holds_nobody_up(office: Office) -> None:
    with socket.create_connection(("127.0.0.1", office.server.server_port), 10):
        start = time.monotonic()
        assert office.raw("GET", "/")[0] == 200
        assert time.monotonic() - start < 5


def test_only_so_many_connections(
    tmp_path: Path, certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "MAX_CONNECTIONS", 2)
    office = Office(tmp_path / "home", certificate)
    try:
        held = [office.connect(), office.connect()]
        with pytest.raises(OSError):
            office.raw("GET", "/")
        for one in held:
            one.close()
        for _ in range(200):
            try:
                assert office.raw("GET", "/")[0] == 200
                break
            except OSError:
                time.sleep(0.01)
        else:
            raise AssertionError("the places were not given back")
    finally:
        office.close()


def test_behind_a_proxy(behind: Office) -> None:
    wrong = {"name": "alice", "password": "wrong"}
    for number in range(PER_ADDRESS):  # what a client claims itself does not count
        came = f"10.0.0.{number}, 192.0.2.1"
        assert behind.ask("", "POST", "/session", wrong, X_Forwarded_For=came)[0] == 403
    assert behind.ask("", "POST", "/session", wrong, X_Forwarded_For="192.0.2.1")[0] == 429
    assert behind.ask("", "POST", "/session", wrong, X_Forwarded_For="192.0.2.2")[0] == 403
    assert behind.server.server_address[0] == "127.0.0.1"
    with pytest.raises(ValueError, match="only this computer"):
        TeamServer(behind.open, NAME, "0.0.0.0", 0, None)  # noqa: S104


def test_what_guesses_are_counted_for() -> None:
    assert network("192.0.2.1") == network("::ffff:192.0.2.1") == "192.0.2.1"
    assert network("2001:db8::1") == network("2001:db8::ffff%eth0") == "2001:db8::/64"
    assert network("") == network("x\n") == "unknown"


def test_the_command(
    desk: Desk,
    certificate: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    served: list[TeamServer] = []
    monkeypatch.setattr(cli, "_run", served.append)
    monkeypatch.setenv("DEADDUCK_OPTIONAL", "team")
    files = [f"--certificate={certificate}/cert.pem", f"--key={certificate}/key.pem"]
    serve = ("team", "serve", "--name", "Dead.Example")
    desk.run("scan", "--quick", desk.file("note", "a"))
    code, text = desk.run(*serve, *files, "--listen", "127.0.0.1:0")
    assert code == 0, text
    assert "https://dead.example:0/" in text
    assert "Cases that belong to nobody: 1" in text
    assert "Nobody has one yet" in text
    code, text = desk.run(*serve, "--behind-proxy", "--listen", "127.0.0.1:0")
    assert (code, "https://dead.example/ " in text) == (0, True)
    assert len(served) == 2
    for wrong, why in (
        ((), "give --certificate"),
        (("--behind-proxy", *files), "give --certificate"),
        (("--behind-proxy", "--listen", "0.0.0.0:0"), "only this computer"),
        ((files[0], f"--key={certificate}/locked.pem"), "has a password"),
        ((files[0], "--key=/nothing"), "/nothing: No such file"),
        ((files[1].replace("key=", "certificate="), files[1]), "not a certificate and its key"),
    ):
        code, text = desk.run(*serve, *wrong)
        assert (code, why in text) == (1, True), text
    assert "must look like" in desk.run("team", "serve", "--name", "a/b", "--behind-proxy")[1]
