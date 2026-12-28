"""Hostile analysers against the real isolation layer. Needs Docker: pytest -m isolation"""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

import pytest

from deadduck.core.model import Outcome
from deadduck.core.store import Store
from deadduck.core.worker import Limits, Runner, WorkerResult

pytestmark = pytest.mark.isolation

SAMPLE = b"MZ harmless stand-in for a Windows program"


class Lab:
    def __init__(self, image: str, store: Store) -> None:
        self.image = image
        self.store = store

    def python(self, code: str, limits: Limits | None = None) -> WorkerResult:
        return self.run(["python", "-c", code], limits)

    def run(self, command: list[str], limits: Limits | None = None) -> WorkerResult:
        return Runner().run(self.image, command, [SAMPLE], len(SAMPLE), self.store.add, limits)


@pytest.fixture
def lab(image: str, tmp_path: Path) -> Lab:
    return Lab(image, Store(tmp_path / "samples", bytes(32)))


def test_sample_goes_in_and_results_come_out(lab: Lab) -> None:
    result = lab.python(
        "import os, pathlib\n"
        "data = pathlib.Path('/in/sample').read_bytes()\n"
        "pathlib.Path('/out/result.json').write_text(str(len(data)))\n"
        "os.makedirs('/out/files/deep')\n"
        "pathlib.Path('/out/files/deep/child').write_bytes(data[::-1])\n"
        "print('done')"
    )
    assert (result.outcome, result.message) == (Outcome.OK, "")
    assert result.result == str(len(SAMPLE)).encode()
    assert result.log == "done\n"
    [child] = result.files
    assert child.name == "deep/child"
    assert b"".join(lab.store.read(child.artefact.sha256)) == SAMPLE[::-1]


@pytest.mark.parametrize(
    "attempt",
    [
        "socket.create_connection(('1.1.1.1', 443), 3)",
        "socket.getaddrinfo('example.com', 443)",
        "open('/in/sample', 'wb')",
        "open('/usr/bin/runsc', 'wb')",
        "open('/deadduck/entry.py', 'a')",
        "os.setuid(1)",
        "os.chown('/tmp', 1, 1)",
        "os.chroot('/tmp')",
        "os.mknod('/tmp/disk', 0o600 | stat.S_IFBLK, os.makedev(8, 0))",
        "os.kill(1, 9) if os.getpid() != 1 else os.kill(2, 9)",
    ],
)
def test_forbidden_actions_fail(lab: Lab, attempt: str) -> None:
    code = (
        f"import os, socket, stat\ntry:\n    {attempt}\nexcept OSError:\n    print('blocked')\n"
        "else:\n    print('ALLOWED')"
    )
    assert lab.python(code).log == "blocked\n"


def test_analyser_has_no_capabilities(lab: Lab) -> None:
    result = lab.run(["sh", "-c", "grep -E '^Cap(Prm|Eff|Bnd)' /proc/self/status"])
    values = [line.split()[1] for line in result.log.splitlines()]
    assert len(values) == 3
    assert {int(value, 16) for value in values} == {0}


def test_kernel_is_not_the_computers_own(lab: Lab) -> None:
    result = lab.python("import os; print(os.uname().release, os.getuid(), sorted(os.environ))")
    assert "gvisor 0 ['HOME', 'LANG', 'PATH']" in result.log.replace("-gvisor", " gvisor")


def test_computer_is_out_of_reach(lab: Lab) -> None:
    bridge = subprocess.run(
        ["docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    with (
        socket.create_server(("0.0.0.0", 0)) as listener,  # noqa: S104 - must stay unreachable
        tempfile.NamedTemporaryFile(prefix="deadduck-canary-") as canary,
    ):
        port = listener.getsockname()[1]
        code = (
            "import os, socket\n"
            f"print(os.path.exists({canary.name!r}))\n"
            f"for host in ({bridge!r}, '127.0.0.1'):\n"
            f"    print(socket.socket().connect_ex((host, {port})) == 0)"
        )
        assert lab.python(code).log.split() == ["False"] * 3


def test_links_are_not_followed(lab: Lab) -> None:
    result = lab.python(
        "import os\nos.makedirs('/out/files')\n"
        "os.symlink('/etc/passwd', '/out/files/link')\n"
        "os.symlink('/etc', '/out/files/folder')\n"
        "os.symlink('/etc/passwd', '/out/result.json')\n"
        "os.mkfifo('/out/files/pipe')"
    )
    assert (result.outcome, result.files, result.result) == (Outcome.OK, (), None)


def test_time_limit(lab: Lab) -> None:
    result = lab.python("while True: pass", Limits(seconds=5))
    assert result.outcome is Outcome.TIMED_OUT
    assert result.seconds < 15


def test_memory_limit(lab: Lab) -> None:
    code = "x = []\nwhile True: x.append(bytearray(50_000_000))"
    result = lab.python(code, Limits(memory_mb=256, output_mb=16))
    assert result.outcome is Outcome.FAILED


def test_disk_limit(lab: Lab) -> None:
    code = "with open('/out/big', 'wb') as f:\n    while True: f.write(bytes(1_000_000))"
    assert lab.python(code, Limits(output_mb=16)).outcome is Outcome.FAILED


def test_process_flood(lab: Lab) -> None:
    result = lab.run(["sh", "-c", "f() { f | f & }; f; sleep 60"], Limits(seconds=8))
    assert result.outcome in (Outcome.FAILED, Outcome.TIMED_OUT)
    assert lab.python("print('still fine')").log == "still fine\n"


def test_endless_text_is_cut(lab: Lab) -> None:
    result = lab.python("print('x' * 5_000_000)")
    assert (result.outcome, len(result.log)) == (Outcome.OK, 64 * 1024)


def workers() -> set[str]:
    command = ["docker", "ps", "-aq", "--filter", "label=deadduck=worker"]
    listed = subprocess.run(command, capture_output=True, text=True, check=True)
    return set(listed.stdout.split())


def test_nothing_is_left_behind(lab: Lab) -> None:
    lab.python("while True: pass", Limits(seconds=3))
    assert workers() == set()


@pytest.mark.parametrize("target", ["deadduck", "deadduck and docker"])
def test_a_worker_stops_when_deadduck_is_killed(lab: Lab, target: str) -> None:
    code = (
        "import sys; from deadduck.core.worker import Limits, Runner\n"
        "command = ['python', '-c', 'while True: pass']\n"
        "Runner().run(sys.argv[1], command, [b'x'], 1, lambda *_: None, Limits(seconds=600))"
    )
    before = workers()
    scan = subprocess.Popen([sys.executable, "-c", code, lab.image], start_new_session=True)
    try:
        wait_until(lambda: bool(workers() - before))
        time.sleep(3)  # until the analyser itself runs
        assert workers() - before
        if target == "deadduck":
            scan.kill()
        else:
            os.killpg(scan.pid, signal.SIGKILL)
        wait_until(lambda: not workers() - before)
    finally:
        with suppress(ProcessLookupError):
            os.killpg(scan.pid, signal.SIGKILL)
        scan.wait()


def test_a_request_with_a_password_is_on_no_command_line(lab: Lab) -> None:
    """Every user of this computer can read those, also of what runs inside a container."""
    secret = f"secret-{uuid.uuid4().hex}"
    seen: list[str] = []

    def look() -> None:
        while not done.is_set():
            for line in Path("/proc").glob("[0-9]*/cmdline"):
                with suppress(OSError):
                    seen.append(line.read_bytes().replace(b"\0", b" ").decode(errors="replace"))
            done.wait(0.05)

    done = threading.Event()
    watcher = threading.Thread(target=look)
    watcher.start()
    try:
        code = "import sys, time; print(sys.argv[-1]); time.sleep(2)"
        command = ["python", "-c", code]
        result = Runner().run(
            lab.image, command, [SAMPLE], len(SAMPLE), lab.store.add, None, secret
        )
    finally:
        done.set()
        watcher.join()
    assert result.log.strip() == secret
    assert any(code in line for line in seen), "the worker itself was never seen"
    assert not [line for line in seen if secret in line]


def test_a_worker_keeps_its_own_time(lab: Lab) -> None:
    options = Runner()._options("deadduck-own-time", Limits(seconds=-5), 1, 0, "unconfined")
    command = ["docker", "run", *options, lab.image, "python", "-c", "while True: pass"]
    worker = subprocess.Popen(command, stdin=subprocess.PIPE)
    try:
        assert worker.stdin is not None
        worker.stdin.write(b"x")
        worker.stdin.flush()
        assert worker.wait(30) == 1
    finally:
        worker.kill()
        worker.communicate()


def wait_until(done: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 30
    while not done():
        assert time.monotonic() < deadline
        time.sleep(0.2)
