"""RUNS A SAMPLE, and records what it does with Tracee. docs/lab.md explains how to use it.

Only for a Linux guest of your sandbox lab that is reset afterwards. Never run it anywhere else:

    sudo python3 linux_guest.py --tracee ./tracee-static SAMPLE recording.jsonl

It refuses to work unless the guest has a file /etc/deadduck-guest, which you put there yourself.
Needs nothing but Python 3.8 or later.
"""

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MARKER = Path("/etc/deadduck-guest")
LARGEST = 200 * 1024 * 1024  # bytes of recording
READY = 60  # seconds for Tracee to start
EVENTS = [
    *("sched_process_fork", "sched_process_exec", "process_execute_failed"),
    *("file_modification", "magic_write", "chmod_common"),
    *("security_inode_unlink", "security_inode_rename", "symlink", "symlinkat"),
    *("security_socket_connect", "security_socket_listen"),
    *("net_packet_dns_request", "net_packet_http_request"),
    *("ptrace", "process_vm_writev", "do_init_module", "security_bpf_prog"),
]
# Waits for a line, and then becomes the sample, so that Tracee can watch it from its first step.
HOLD = "import os, sys; sys.stdin.readline(); os.dup2(os.open(os.devnull, 0), 0);"
HOLD += "os.execv(sys.argv[1], sys.argv[1:])"


def main(argv: "list[str] | None" = None, marker: Path = MARKER) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sample", type=Path)
    parser.add_argument("recording", type=Path, help="the new file to give to DeadDuck")
    parser.add_argument("arguments", nargs="*", help="arguments for the sample, after --")
    parser.add_argument("--tracee", default="tracee", help="where Tracee's program is")
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument(
        "--user", type=int, default=0, help="number of the user to run it as (default: root)"
    )
    asked = parser.parse_args(argv)
    if not marker.exists():
        parser.error(f"this is no sandbox guest. If it really is one: sudo touch {marker}")
    if os.geteuid() != 0:
        parser.error("Tracee needs root")
    if asked.recording.exists():
        parser.error(f"{asked.recording} exists already")
    with tempfile.TemporaryDirectory(prefix="run-") as folder:
        record(asked, Path(folder))
    return 0


def record(asked: argparse.Namespace, folder: Path) -> None:
    folder.chmod(0o755)
    data = asked.sample.read_bytes()
    home = folder / "home"  # of its own, because the sample can have any name
    home.mkdir()
    sample = home / asked.sample.name
    sample.write_bytes(data)
    sample.chmod(0o755)
    for path in (home, sample):
        os.chown(path, asked.user, asked.user)
    events, notes = folder / "events", folder / "tracee"
    read, write = os.pipe()
    held = subprocess.Popen(
        [sys.executable, "-I", "-c", HOLD, str(sample), *asked.arguments],
        stdin=read,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=str(home),
        start_new_session=True,
        preexec_fn=lambda: become(asked.user),
    )
    command = [asked.tracee, "--output", f"json:{events}", "--output", "option:parse-arguments"]
    command += ["--install-path", str(notes), "--scope", f"pid={held.pid}", "--scope", "follow"]
    command += ["--events", ",".join(EVENTS)]
    log = folder / "log"
    with log.open("wb") as output:
        tracee = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
    try:
        wait_for(tracee, notes / "tracee.pid", log)
        started = time.time()
        os.write(write, b"\n")
        ended = watch(asked.seconds, events, tracee)
    finally:
        # First the recorder, so that the end of the sample is not taken for something it did.
        stop(tracee)
        with contextlib.suppress(OSError):
            os.killpg(held.pid, signal.SIGKILL)
        held.wait()
        os.close(read)
        os.close(write)
    about = {
        "deadduck_recording": 1,
        "name": asked.sample.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "arguments": asked.arguments,
        "started": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(started)),
        "seconds": round(time.time() - started),
        "machine": os.uname().nodename,
        "ended": ended,
    }
    with asked.recording.open("xb") as target, events.open("rb") as source:
        target.write(json.dumps(about).encode() + b"\n")
        shutil.copyfileobj(source, target)
    print(f"Wrote {asked.recording}. Now reset this guest before you use it again.")


def become(user: int) -> None:
    if user:
        os.setgroups([])
        os.setgid(user)
        os.setuid(user)


def wait_for(tracee: "subprocess.Popen[bytes]", ready: Path, log: Path) -> None:
    end = time.monotonic() + READY
    while not ready.exists():
        if tracee.poll() is not None or time.monotonic() > end:
            raise SystemExit("Tracee did not start:\n" + log.read_text(errors="replace")[-2000:])
        time.sleep(0.2)
    time.sleep(1)


def watch(seconds: int, events: Path, tracee: "subprocess.Popen[bytes]") -> str:
    """Wait for the end. A sample can leave others behind, so its own end does not count."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if tracee.poll() is not None:
            return "tracee stopped"
        if events.exists() and events.stat().st_size > LARGEST:
            return "too much"
        time.sleep(0.2)
    return "time"


def stop(tracee: "subprocess.Popen[bytes]") -> None:
    tracee.send_signal(signal.SIGINT)
    try:
        tracee.wait(20)
    except subprocess.TimeoutExpired:
        tracee.kill()
        tracee.wait()


if __name__ == "__main__":
    sys.exit(main())
