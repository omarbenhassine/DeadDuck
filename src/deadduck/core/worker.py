"""Runs one analyser on one sample in a disposable, isolated container.

Everything that comes back is hostile. This module reads only a simple list of sized blocks from
the worker, and refuses to read more than the limits allow. It never interprets their contents.
"""

import json
import re
import struct
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass
from functools import cached_property
from importlib.resources import as_file, files
from itertools import chain
from typing import BinaryIO, cast

from deadduck.core.installed import Installed, RecordError, read_record
from deadduck.core.model import Artefact, Outcome

MB = 1024 * 1024
MAX_RESULT = 16 * MB
MAX_NAME = 4096
MAX_LOG = 64 * 1024
FRAME = struct.Struct(">cQ")
APPARMOR_PROFILE = "deadduck-worker"
MISSING = "Docker is not installed, or not on the PATH"
OFF = "Docker is not running. Start it, for example with: sudo systemctl start docker"
NOT_RUNNING = re.compile(r"failed to connect to the docker API|Cannot connect to the Docker daemon")
GRACE = 10
"""How many seconds later than here the time limit ends a worker that nobody watches any more."""

type Keep = Callable[[BinaryIO, int], Artefact]
"""Stores one extracted file: given its bytes and the largest size allowed."""


@dataclass(frozen=True)
class Limits:
    seconds: float = 60
    memory_mb: int = 1024
    output_mb: int = 256
    files: int = 1000
    processors: float = 2


CEILING = Limits(seconds=900, memory_mb=4096, output_mb=1024, files=5000, processors=4)
"""The most any plugin may ask for, unless the analyst's settings say otherwise."""


@dataclass(frozen=True)
class ExtractedFile:
    name: str  # hostile text, never a path to use
    artefact: Artefact


@dataclass(frozen=True)
class WorkerResult:
    outcome: Outcome
    message: str  # why the outcome is not OK, in plain words
    seconds: float
    result: bytes | None = None  # result.json, not yet checked
    log: str = ""
    files: tuple[ExtractedFile, ...] = ()


class WorkerError(Exception):
    """Workers cannot run at all, for example because Docker is missing."""


class DockerError(WorkerError):
    """Docker is missing, is not running or does not answer."""


class WorkerStopped(Exception):
    """The run was abandoned because ``Runner.stop`` was called."""


class _BadStream(Exception):
    pass


class _LimitReached(Exception):
    pass


class _Block:
    """The bytes of one frame, readable like a file."""

    def __init__(self, source: BinaryIO, size: int) -> None:
        self._source = source
        self.left = size

    def read(self, size: int = -1) -> bytes:
        wanted = self.left if size < 0 else min(size, self.left)
        data = self._source.read(wanted) if wanted else b""
        if len(data) < wanted:
            raise _BadStream
        self.left -= len(data)
        return data


class Runner:
    def __init__(self, docker: str = "docker") -> None:
        self._docker = docker
        self._stop = threading.Event()

    def stop(self) -> None:
        """Kill every worker of this runner. Their runs raise WorkerStopped."""
        self._stop.set()

    def _ask(self, *arguments: str) -> str:
        try:
            done = subprocess.run(
                [self._docker, *arguments], capture_output=True, text=True, timeout=60
            )
        except FileNotFoundError:
            raise DockerError(MISSING) from None
        except subprocess.TimeoutExpired:
            raise DockerError("Docker does not answer. Restart it, and try again") from None
        if done.returncode != 0:
            if NOT_RUNNING.search(done.stderr):
                raise DockerError(OFF)
            raise WorkerError(f"Docker reported: {done.stderr.strip()[-500:]}")
        return done.stdout.strip()

    @cached_property
    def _installed(self) -> Installed:
        try:
            return read_record()
        except RecordError as error:
            raise WorkerError(str(error)) from None

    @cached_property
    def _uses_apparmor(self) -> bool:
        options = json.loads(self._ask("info", "--format", "{{json .SecurityOptions}}")) or []
        return any(option.startswith("name=apparmor") for option in options)

    def version(self) -> str:
        """Docker's own version, which also shows that it answers."""
        return self._ask("version", "--format", "{{.Server.Version}}")

    def image_id(self, image: str) -> str:
        """The exact version of an image, which changes whenever its contents do.

        An installed copy uses only the images that it was installed with, whatever has their
        names by now.
        """
        exact = self._installed.images.get(image, image)
        return self._ask("image", "inspect", "--format", "{{.Id}}", exact)

    def _options(
        self, name: str, limits: Limits, sample_size: int, request_size: int, seccomp: str
    ) -> list[str]:
        # The sample and results live in the container's memory-backed /tmp.
        disk_mb = sample_size // MB + limits.output_mb + 16
        memory = f"{limits.memory_mb + disk_mb}m"
        options = [
            *("--rm", "--interactive", "--name", name, "--label", "deadduck=worker"),
            *("--pull", "never", "--log-driver", "none"),
            *("--env", f"DEADDUCK_SAMPLE_SIZE={sample_size}"),
            *("--env", f"DEADDUCK_REQUEST_SIZE={request_size}"),
            *("--env", f"DEADDUCK_SECONDS={limits.seconds + GRACE}"),
            *("--network", "none", "--read-only"),
            *("--user", "1000:1000", "--cap-drop", "ALL", "--cap-add", "SYS_CHROOT"),
            *("--security-opt", "no-new-privileges", "--security-opt", f"seccomp={seccomp}"),
            *("--memory", memory, "--memory-swap", memory, "--pids-limit", "512"),
            *("--cpus", str(limits.processors)),
            *("--tmpfs", f"/tmp:size={disk_mb}m,mode=1777,nosuid,nodev"),  # noqa: S108
        ]
        if self._uses_apparmor:
            options += ["--security-opt", f"apparmor={self._installed.profile or APPARMOR_PROFILE}"]
        return options

    def run(
        self,
        image: str,
        command: Iterable[str],
        sample: Iterable[bytes],
        sample_size: int,
        keep: Keep,
        limits: Limits | None = None,
        request: str = "",
    ) -> WorkerResult:
        """Run ``command`` in ``image`` on the sample, and store each file it extracts.

        ``request`` becomes the command's last argument inside gVisor. It can hold passwords, so it
        never stands on a command line that other users of this computer can read.
        """
        limits = limits or Limits()
        name = f"deadduck-{uuid.uuid4().hex}"
        started = time.monotonic()
        with as_file(files("deadduck.worker_image") / "seccomp.json") as seccomp:
            asked = request.encode()
            options = self._options(name, limits, sample_size, len(asked), str(seccomp))
            try:
                process = subprocess.Popen(
                    [self._docker, "run", *options, image, *command],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except FileNotFoundError:
                raise DockerError(MISSING) from None
            session = _Session(process, lambda: self._kill(name), limits, started, self._stop)
            result = session.run(chain(sample, [asked]), keep)
        if result.outcome is Outcome.FAILED:
            self.version()  # raises DockerError if Docker itself stopped, not the file
        return result

    def _kill(self, name: str) -> None:
        with suppress(WorkerError):  # It may have stopped by itself already.
            self._ask("kill", name)


class _Session:
    """One running worker."""

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        kill: Callable[[], None],
        limits: Limits,
        started: float,
        stop: threading.Event,
    ) -> None:
        self._process = process
        self._kill = kill
        self._limits = limits
        self._started = started
        self._stop = stop
        self._timed_out = False
        self._finished = threading.Event()
        self._errors = b""
        self._result: bytes | None = None
        self._log = ""
        self._files: list[ExtractedFile] = []
        self._code: int | None = None

    def run(self, sample: Iterable[bytes], keep: Keep) -> WorkerResult:
        helpers = [threading.Thread(target=task) for task in (self._watch_clock, self._read_errors)]
        for helper in helpers:
            helper.start()
        limit = ""
        broken = False
        clean = False
        try:
            self._send(sample)
            try:
                self._receive(keep)
            except _LimitReached as reached:
                limit = str(reached)
            except _BadStream:
                broken = True
            clean = True
        finally:
            self._finished.set()
            if limit or broken or not clean or self._timed_out:
                self._kill()
            assert self._process.stdin is not None and self._process.stdout is not None
            with suppress(BrokenPipeError):
                self._process.stdin.close()
            self._process.stdout.close()
            self._process.wait()
            for helper in helpers:
                helper.join()
        if self._stop.is_set() and self._code is None:
            raise WorkerStopped
        return self._summary(limit, broken=broken)

    def _summary(self, limit: str, *, broken: bool) -> WorkerResult:
        if self._timed_out and self._code is None:
            outcome = Outcome.TIMED_OUT
            message = f"stopped at the {self._limits.seconds:g} second time limit"
        elif broken:
            if self._process.returncode == 125:  # Docker's own code for "could not start"
                raise WorkerError(self._errors.decode(errors="replace").strip()[-500:])
            outcome = Outcome.FAILED
            message = "the worker stopped unexpectedly, possibly because it ran out of memory"
        elif limit:
            outcome, message = Outcome.INCOMPLETE, limit
        elif self._code == 137:  # killed from outside, which is how Linux ends memory shortages
            outcome = Outcome.FAILED
            message = "the analyser was killed, probably because it ran out of memory"
        elif self._code != 0:
            outcome, message = Outcome.FAILED, f"the analyser failed with exit code {self._code}"
        else:
            outcome, message = Outcome.OK, ""
        return WorkerResult(
            outcome,
            message,
            time.monotonic() - self._started,
            self._result,
            self._log,
            tuple(self._files),
        )

    def _watch_clock(self) -> None:
        deadline = self._started + self._limits.seconds
        while not self._stop.is_set() and time.monotonic() < deadline:
            if self._finished.wait(min(0.2, max(deadline - time.monotonic(), 0))):
                return
        self._timed_out = True
        # The container may still be starting, so keep trying until it is gone.
        while not self._finished.wait(0.5):
            self._kill()

    def _read_errors(self) -> None:
        assert self._process.stderr is not None
        with self._process.stderr as stream:
            self._errors = stream.read(MAX_LOG)
            while stream.read(MAX_LOG):
                pass

    def _send(self, sample: Iterable[bytes]) -> None:
        assert self._process.stdin is not None
        # A worker that dies early closes the pipe. Reading its output then explains why.
        # The pipe stays open, because its end tells the worker that DeadDuck is gone.
        with suppress(BrokenPipeError):
            for chunk in sample:
                self._process.stdin.write(chunk)
            self._process.stdin.flush()

    def _receive(self, keep: Keep) -> None:
        assert self._process.stdout is not None
        source = cast(BinaryIO, self._process.stdout)
        allowance = self._limits.output_mb * MB
        name: str | None = None
        while True:
            header = source.read(FRAME.size)
            if len(header) < FRAME.size:
                raise _BadStream
            kind, size = FRAME.unpack(header)
            block = _Block(source, size)
            if kind == b"J" and self._result is None:
                if size > MAX_RESULT:
                    raise _LimitReached("the analyser's result was too large to read")
                self._result = block.read()
            elif kind == b"N" and name is None and size <= MAX_NAME:
                if len(self._files) >= self._limits.files:
                    raise _LimitReached(f"stopped after {self._limits.files} extracted files")
                name = block.read().decode("utf-8", errors="replace")
            elif kind == b"D" and name is not None:
                if size > allowance:
                    raise _LimitReached(
                        f"stopped at the {self._limits.output_mb} MB limit for extracted files"
                    )
                allowance -= size
                self._files.append(ExtractedFile(name, keep(cast(BinaryIO, block), size)))
                if block.left:
                    raise _BadStream
                name = None
            elif kind == b"L" and size <= MAX_LOG:
                self._log = block.read().decode("utf-8", errors="replace")
            elif kind == b"E" and size <= 4:
                with suppress(ValueError):
                    self._code = int(block.read())
                if self._code is None:
                    raise _BadStream
                return
            else:
                raise _BadStream
