"""Check that analysis tools work, and cannot escape, inside gVisor in an ordinary container.

Needs Python 3.12+ and Docker. Uses only harmless files. Run from the repository root:

    python tools/isolation_trial/trial.py --report report.md
"""

import argparse
import json
import platform
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from pathlib import Path

HERE = Path(__file__).parent
PROFILES = HERE.parents[1] / "src/deadduck/worker_image"
IMAGE = "deadduck-isolation-trial"
CAPA = "capa -q -j -r /opt/capa-rules -s /opt/capa-sigs"
TOOLS = {
    "Magika: identify a file": "magika --json /samples/small.exe",
    "7-Zip: open a protected archive": (
        "7zz x -bso0 -pinfected -o/tmp/out /samples/protected.7z && sha256sum /tmp/out/small.exe"
    ),
    "capa: small program": f"{CAPA} /samples/small.exe",
    "capa: larger program": f"{CAPA} /samples/large.exe",
}
MAX_OUTPUT = 20_000_000


def comparable(output: bytes) -> str:
    """The output without the parts that capa changes on every run.

    capa records when it ran, gives some subrules a random name, and lists rules in any order.
    """
    text = re.sub(r'"timestamp": *"[^"]*"', '"timestamp":""', output.decode(errors="replace"))
    text = re.sub(r'(?<=/)[0-9a-f]{32}(?=")', "", text)
    try:
        return json.dumps(json.loads(text), sort_keys=True)
    except json.JSONDecodeError:
        return text


@dataclass(frozen=True)
class Result:
    code: int | None  # None means the time limit was reached
    output: bytes
    errors: str
    seconds: float


@cache
def apparmor_options() -> tuple[str, ...]:
    """Use DeadDuck's AppArmor profile where Docker applies AppArmor. See apparmor.profile."""
    found = subprocess.run(
        ["docker", "info", "-f", "{{.SecurityOptions}}"], capture_output=True, text=True, check=True
    )
    if "name=apparmor" not in found.stdout:
        return ()
    return ("--security-opt", "apparmor=deadduck-worker")


def docker_options(name: str, memory: str) -> list[str]:
    return [
        *("--rm", "--name", name, "--network", "none", "--read-only"),
        *("--cap-drop", "ALL", "--cap-add", "SYS_CHROOT"),
        *("--security-opt", "no-new-privileges"),
        *("--security-opt", f"seccomp={PROFILES / 'seccomp.json'}"),
        *apparmor_options(),
        *("--memory", memory, "--memory-swap", memory, "--pids-limit", "512", "--cpus", "2"),
        *("--tmpfs", "/tmp:size=512m,mode=1777"),  # noqa: S108
        *("--env", "DEADDUCK_CANARY=outer-container-only"),
    ]


def run(mode: str, command: str, *, seconds: float = 600, memory: str = "3g") -> Result:
    name = f"deadduck-trial-{uuid.uuid4().hex[:12]}"
    # Some tools look up their own user name, so the plain runs use the same user as gVisor's.
    user = ["--user", "65534:65534"] if mode == "plain" else []
    arguments = ["docker", "run", *docker_options(name, memory), *user]
    started = time.monotonic()
    try:
        done = subprocess.run(
            [*arguments, IMAGE, mode, "sh", "-c", command], capture_output=True, timeout=seconds
        )
        code: int | None = done.returncode
        output, errors = done.stdout, done.stderr
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        code, output, errors = None, b"", b"time limit reached"
    elapsed = time.monotonic() - started
    return Result(code, output[:MAX_OUTPUT], errors.decode(errors="replace")[-600:], elapsed)


def left_behind() -> bool:
    listed = subprocess.run(
        ["docker", "ps", "-aq", "--filter", "name=deadduck-trial-"],
        capture_output=True,
        check=True,
    )
    return bool(listed.stdout.strip())


def check_tools(repeats: int) -> tuple[list[str], bool]:
    rows = [
        "| Tool | Works | Same result | Plain container | With gVisor |",
        "|---|---|---|---|---|",
    ]
    passed = True
    for label, command in TOOLS.items():
        # Side by side, so both see the same machine load. Each may use two processor cores.
        with ThreadPoolExecutor(2) as pool:
            pairs = [
                list(pool.map(run, ("plain", "gvisor"), (command, command))) for _ in range(repeats)
            ]
        plain, guarded = zip(*pairs, strict=True)
        works = all(item.code == 0 and item.output for item in [*plain, *guarded])
        outputs = {comparable(item.output) for item in [*plain, *guarded]}
        same = len(outputs) == 1
        times = [statistics.median(r.seconds for r in group) for group in (plain, guarded)]
        rows.append(
            f"| {label} | {answer(works)} | {answer(same)} | {times[0]:.1f} s | {times[1]:.1f} s |"
        )
        if not (works and same):
            passed = False
            print(f"{label}: {guarded[0].errors}", file=sys.stderr)
    return rows, passed


def check_escapes() -> dict[str, bool]:
    with (
        socket.create_server(("0.0.0.0", 0)) as listener,  # noqa: S104 - a target that must stay unreachable
        tempfile.NamedTemporaryFile(prefix="deadduck-canary-") as canary,
    ):
        port = listener.getsockname()[1]
        found = run("gvisor", f"python /trial/probe.py {host_address()} {port} {canary.name}")
    try:
        checks: dict[str, bool] = json.loads(found.output)
    except json.JSONDecodeError:
        print(f"Probe failed: {found.errors}", file=sys.stderr)
        return {"probe ran": False}

    memory = run("gvisor", "python -c 'x = bytearray(2 * 1024**3); print(1)'", memory="512m")
    checks["memory use limited"] = memory.code not in (0, None) and not memory.output
    endless = run("gvisor", "while true; do :; done", seconds=5)
    checks["endless loop stopped"] = endless.code is None and endless.seconds < 20
    forks = run("gvisor", "f() { f | f & }; f; sleep 60; echo survived", seconds=10)
    checks["process flood contained"] = b"survived" not in forks.output and forks.seconds < 30
    checks["host still works afterwards"] = run("gvisor", "echo ok").output.strip() == b"ok"
    checks["nothing left behind"] = not left_behind()
    return checks


def host_address() -> str:
    """The host's address on Docker's default bridge, or loopback if there is none."""
    found = subprocess.run(
        ["docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}"],
        capture_output=True,
        text=True,
    )
    return found.stdout.strip() or "127.0.0.1"


def answer(value: bool) -> str:
    return "yes" if value else "**NO**"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--report", type=Path, help="also write the results to this file")
    parser.add_argument("--repeats", type=int, default=1, help="timed runs of each tool")
    parser.add_argument(
        "--build-option", action="append", default=[], help="passed to docker build"
    )
    arguments = parser.parse_args()

    build = ["docker", "build", "--quiet", "--tag", IMAGE, *arguments.build_option, str(HERE)]
    subprocess.run(build, check=True, stdout=subprocess.DEVNULL)

    started = run("gvisor", "uname -r")
    if started.code != 0:
        print(f"gVisor did not start:\n{started.errors}", file=sys.stderr)
        return 1
    rows, tools_passed = check_tools(arguments.repeats)
    checks = check_escapes()
    engine = subprocess.run(
        ["docker", "info", "-f", "{{.OperatingSystem}}, Docker {{.ServerVersion}}"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    lines = [
        f"System: {engine}, kernel {platform.release()}",
        "",
        *rows,
        "",
        "| Containment check | Passed |",
        "|---|---|",
        *(f"| {name} | {answer(ok)} |" for name, ok in checks.items()),
    ]
    text = "\n".join(lines) + "\n"
    print(text)
    if arguments.report:
        arguments.report.write_text(text, encoding="utf-8")
    return 0 if tools_passed and all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
