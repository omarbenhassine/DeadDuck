"""Entry point for the ``deadduck`` command."""

import argparse
import getpass
import ipaddress
import json
import os
import re
import signal
import sqlite3
import stat
import sys
import threading
import time
import webbrowser
from collections.abc import Iterable, Sequence
from contextlib import ExitStack
from pathlib import Path
from typing import Any, BinaryIO

from deadduck import __version__
from deadduck.ai import models
from deadduck.ai.explain import explain
from deadduck.ai.models import ModelError
from deadduck.api.server import Server
from deadduck.api.team import TeamServer, encryption
from deadduck.cli import show
from deadduck.cli.doctor import examine
from deadduck.core import practice, report
from deadduck.core.compare import describe, related
from deadduck.core.database import DatabaseError
from deadduck.core.gate import Action, Gate, RefusedError, State
from deadduck.core.model import (
    Access,
    Answer,
    Case,
    Detonation,
    DetonationState,
    EvidenceKind,
    JobState,
    Request,
    Role,
)
from deadduck.core.overview import (
    as_json,
    describe_entry,
    describe_event,
    describe_finding,
    describe_request,
    describe_suggestion,
    describe_user,
)
from deadduck.core.plugin import OPTIONAL, ManifestError, chosen_extras
from deadduck.core.postgres import SETTINGS, address_in, move, owner_of
from deadduck.core.schedule import CaseBusyError, CaseLimits, Progress
from deadduck.core.store import StoreError, load_key
from deadduck.core.team import Team, TeamError, given
from deadduck.core.text import printable, refanged
from deadduck.core.trouble import in_plain_words
from deadduck.core.worker import WorkerError
from deadduck.core.workspace import UnfitError, Workspace, default_home, with_passwords
from deadduck.core.yara_draft import DraftError
from deadduck.mcp.protocol import Server as McpServer
from deadduck.mcp.tools import INSTRUCTIONS, Desk
from deadduck.sandbox.cape import Cape
from deadduck.sandbox.detonate import Detonator, plan
from deadduck.sandbox.settings import MODES, WORD, SandboxError, load

INCOMPLETE = 30
EXIT_HELP = """exit codes:
  0   done. After a scan it says nothing about whether the file is malware
  30  done, but something in the case was not checked
  1   something went wrong
  2   the command was not understood
  130 stopped with Ctrl-C
"""


MAX_FOUND = 200
TEAM = "team"
HOST_NAME = re.compile(r"[A-Za-z0-9.-]{1,253}(?::\d{1,5})?")


class UsageError(Exception):
    """The analyst asked for something that does not exist or cannot be done."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deadduck",
        description="Analyse suspicious files privately and link every finding to its evidence.",
        epilog=EXIT_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"deadduck {__version__}")
    parser.add_argument(
        "--home",
        type=Path,
        help="folder for cases and samples (default: $DEADDUCK_HOME, or else"
        " ~/.local/share/deadduck)",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND", title="commands")

    def add(name: str, text: str, *, listed: bool = True) -> argparse.ArgumentParser:
        if listed:
            command = commands.add_parser(name, help=text, description=text)
        else:
            command = commands.add_parser(name, description=text)
        if name != "mcp":  # which always speaks to another program
            command.add_argument(
                "--json", action="store_true", help="print data for other programs"
            )
        return command

    def add_work(name: str, text: str) -> argparse.ArgumentParser:
        command = add(name, text)
        command.add_argument("--quick", action="store_true", help="leave out the slower checks")
        limits = CaseLimits()
        group = command.add_argument_group("limits of the case")
        for option, default, name, text in (
            ("--depth", limits.depth, "LEVELS", "how deep to follow files inside files"),
            ("--files", limits.files, "COUNT", "how many files to check"),
            ("--megabytes", limits.total_mb, "MB", "how large all files may be together"),
            (
                "--minutes",
                int(limits.seconds / 60),
                "MINUTES",
                "when to start no more checks, counted anew for the slower ones",
            ),
        ):
            group.add_argument(
                option,
                type=_count,
                default=default,
                metavar=name,
                help=f"{text} (default: {default})",
            )
        return command

    scan = add_work("scan", "Analyse files in a new case")
    scan.add_argument("path", nargs="+", help="a file, or - for standard input")
    scan.add_argument("--title", default="", help="name of the case (default: the file's name)")
    scan.add_argument("--password", action="append", default=[], help="password of a locked file")
    add_work("practice", "Try DeadDuck with a harmless example")
    resume = add_work("resume", "Carry on with a case that is not finished")
    resume.add_argument("case")
    password = add_work("add-password", "Open a case's locked files with a password")
    password.add_argument("case")
    password.add_argument("password", nargs="?", help="asked for if left out")

    add("case", "List cases, or show one").add_argument("case", nargs="?")
    shown = add("show", "Show a finding with its evidence, a file, or a case")
    shown.add_argument("what", help="F-12, the start of a file's SHA-256, or a case number")
    add("tree", "Show which file came out of which").add_argument("case")
    iocs = add("iocs", "List addresses, paths and hashes to search for")
    iocs.add_argument("case")
    iocs.add_argument(
        "--raw", action="store_true", help="leave addresses clickable, as --json always does"
    )
    add("compare", "Find other cases that have something in common with a case").add_argument(
        "case"
    )
    search = add("search", "Find a text in every case")
    search.add_argument("text", help="part of a name, address or finding, or start of a SHA-256")
    export = add("export", "Write a sample to a ZIP with the password: infected")
    export.add_argument("file", help="the start of the file's SHA-256")
    export.add_argument("target", type=Path, help="the new ZIP file")
    apart = add("decompile", "Turn a program back into readable code, which can take many minutes")
    apart.add_argument("file", help="the start of the file's SHA-256")
    apart.add_argument("target", nargs="?", type=Path, help="also write the code to this new file")
    yara = add("draft-yara", "Draft a YARA rule for a file, and try it on harmless files")
    yara.add_argument("file", help="the start of the file's SHA-256")
    yara.add_argument("target", nargs="?", type=Path, help="write the rule to this new file")
    yara.add_argument(
        "--harmless",
        action="append",
        default=[],
        type=Path,
        metavar="FOLDER",
        help="also try it on every file in here, which only you can say are harmless",
    )
    sigma = add("draft-sigma", "Draft Sigma rules from what a sandbox recorded")
    sigma.add_argument("case")
    sigma.add_argument("target", nargs="?", type=Path, help="write the rules to this new file")
    sigma.add_argument(
        "--harmless",
        action="append",
        default=[],
        metavar="CASE",
        help="leave out what the harmless programs in this case do too",
    )
    written = add("report", "Write a report that opens without a network")
    written.add_argument("case")
    written.add_argument(
        "target",
        nargs="?",
        type=Path,
        help="new file ending in .html or .json (default: deadduck-case-NUMBER.html)",
    )
    run = add_work("detonate", "Run a file in your sandbox, after you approve it")
    run.add_argument("file", help="the start of the file's SHA-256")
    run.add_argument("--network", choices=MODES, default=MODES[0], help="(default: simulated)")
    run.add_argument(
        "--seconds",
        type=_count,
        default=200,
        help="how long to watch it, from 30 to 1800 (default: 200)",
    )
    run.add_argument("--machine", type=_word, help="(default: the sandbox chooses)")
    collect = add_work("collect", "Fetch sandbox results that were not ready before")
    collect.add_argument("case")
    add("approvals", "List every request to run a file, and what became of it")
    approve = add_work("approve", "Read a request, and carry it out if you agree")
    approve.add_argument("request", type=_count)
    add("refuse", "Turn a request down").add_argument("request", type=_count)
    add("share", "Let AI programs read a case, see docs/ai.md").add_argument("case")
    add("unshare", "Stop letting AI programs read a case").add_argument("case")
    claims = add("suggestions", "List what an AI suggested about a case, and judge it")
    claims.add_argument("case")
    claims.add_argument("--accept", type=_count, action="append", default=[], metavar="NUMBER")
    claims.add_argument("--dismiss", type=_count, action="append", default=[], metavar="NUMBER")
    add("explain", "Ask your AI model what a case means, see docs/ai.md").add_argument("case")
    mcp = add("mcp", "Serve the shared cases to an AI program that starts this command")
    mcp.add_argument(
        "--harmless",
        action="append",
        default=[],
        type=Path,
        metavar="FOLDER",
        help="try drafted YARA rules on every file in here",
    )
    purge = add("purge", "Delete a case and its samples for good")
    purge.add_argument("case")
    purge.add_argument("--yes", action="store_true", help="do not ask")
    gui = add("gui", "Open the web interface, which only this computer can reach")
    gui.add_argument("--port", type=_port, default=0, help="(default: any that is free)")
    gui.add_argument("--no-browser", action="store_true", help="only print the address")
    text = "Manage the people who share this DeadDuck, see docs/team.md"
    _add_team(add("team", text, listed=TEAM in chosen_extras()))
    add("plugins", "List the analysis plugins")
    add("doctor", "Check that this computer can run DeadDuck")
    return parser


def _add_team(team: argparse.ArgumentParser) -> None:
    commands = team.add_subparsers(dest="team", metavar="ACTION", title="actions", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        action = commands.add_parser(name, help=text, description=text)
        # No default, or it would undo a --json that stands before the action.
        action.add_argument(
            "--json", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS
        )
        return action

    new = add("add", "Make an account, and a code to choose its password with")
    new.add_argument("name")
    new.add_argument("--reader", action="store_true", help="may only read cases, and open none")
    add("list", "List the accounts")
    for name, text in (
        ("reset", "Give somebody a new code, and end the old password now"),
        ("off", "Stop letting somebody in, now"),
        ("on", "Let somebody in again"),
    ):
        add(name, text).add_argument("name")
    give = add("give", "Let somebody work on a case, or change what they may do with it")
    give.add_argument("name")
    give.add_argument("case", nargs="+")
    give.add_argument(
        "--as", dest="access", choices=list(Access), default=Access.EDITOR, help="(default: editor)"
    )
    take = add("take", "Stop letting somebody see a case")
    take.add_argument("name")
    take.add_argument("case", nargs="+")
    postgres = add(
        "postgres", "Move the cases into a PostgreSQL database, and use that from now on"
    )
    postgres.add_argument("address", help="such as postgresql://deadduck@db.example/deadduck")
    serve = add("serve", "Serve the cases to the team, over an encrypted connection")
    serve.add_argument(
        "--name", required=True, help="what people type after https://, such as deadduck.example"
    )
    serve.add_argument(
        "--listen",
        type=_place,
        metavar="ADDRESS:PORT",
        help="(default: 0.0.0.0:443, or 127.0.0.1:8080 behind a proxy)",
    )
    serve.add_argument("--certificate", type=Path, metavar="FILE", help="PEM, with its chain")
    serve.add_argument("--key", type=Path, metavar="FILE", help="PEM, without a password")
    serve.add_argument(
        "--behind-proxy", action="store_true", help="a proxy on this computer does the encryption"
    )
    add("journal", "Show who did what").add_argument(
        "--last", type=_count, default=100, metavar="LINES", help="(default: 100)"
    )


def _port(text: str) -> int:
    if not (text.isascii() and text.isdigit() and int(text) < 65536):
        raise argparse.ArgumentTypeError("must be a number up to 65535")
    return int(text)


def _place(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    try:
        return str(ipaddress.ip_address(host.strip("[]"))), _port(port)
    except ValueError:
        raise argparse.ArgumentTypeError("must look like 192.0.2.1:443 or [::]:443") from None


def _word(text: str) -> str:
    if not WORD.fullmatch(text):
        raise argparse.ArgumentTypeError("must be a plain name")
    return text


def _count(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 0 < int(text) < 1_000_000):
        raise argparse.ArgumentTypeError("must be a number from 1 to 999999")
    return int(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    asked = parser.parse_args(argv)
    if asked.command is None:
        parser.print_help()
        return 0
    home = asked.home or default_home()
    # Somebody who mistypes the name of a workspace should not wonder where the cases are.
    new = bool(asked.home or os.environ.get("DEADDUCK_HOME")) and not home.exists()
    try:
        with Workspace(home) as workspace:
            if new:
                print(f"Made a new, empty workspace in {home}", file=sys.stderr)
            code = COMMANDS[asked.command](workspace, asked)
            sys.stdout.flush()  # so that a reader who has gone is noticed here
            return code
    except KeyboardInterrupt:
        print("Stopped. Finished work is kept.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # The reader, such as "head", has seen enough.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (
        CaseBusyError,
        DatabaseError,
        DraftError,
        ManifestError,
        ModelError,
        OSError,
        RefusedError,
        SandboxError,
        StoreError,
        TeamError,
        UnfitError,
        UsageError,
        WorkerError,
        sqlite3.Error,
    ) as error:
        print(f"deadduck: {printable(in_plain_words(error), 1000)}", file=sys.stderr)
        return 1


# Finding things


def _case(workspace: Workspace, text: str) -> Case:
    case = workspace.db.case(int(text)) if re.fullmatch(r"\d{1,9}", text) else None
    if case is None:
        raise UsageError(f"there is no case {text}. To list cases: deadduck case")
    return case


def _file(workspace: Workspace, text: str) -> str:
    found = workspace.db.find_artefacts(text) if re.fullmatch(r"[0-9a-fA-F]{6,64}", text) else []
    if len(found) != 1:
        raise UsageError(
            f"{text} fits more than one file. Give more of its SHA-256"
            if found
            else f"there is no file {text}. Give at least 6 letters of its SHA-256"
        )
    return found[0]


# Printing


def _print(lines: Iterable[str]) -> None:
    encoding = sys.stdout.encoding or "utf-8"
    for line in lines:
        print(line.encode(encoding, "replace").decode(encoding))


def _colour() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _print_json(data: object) -> None:
    # ASCII only, so text from a sample cannot disturb a terminal here either.
    print(json.dumps(data, indent=2))


def _print_case(workspace: Workspace, case: Case, asked: Any, seconds: float | None = None) -> int:
    view = workspace.overview(case)
    if asked.json:
        _print_json(view)
    else:
        _print(show.summary(view, colour=_colour(), seconds=seconds))
    return INCOMPLETE if view["summary"]["not_checked"] else 0


def _question(asked: Any, lines: Iterable[str], question: str) -> str:
    """Ask the person at the terminal. No answer is an empty one, which never means yes.

    With --json the question is not mixed with the data.
    """
    stream = sys.stderr if asked.json else sys.stdout
    encoding = stream.encoding or "utf-8"
    for line in lines:
        print(line.encode(encoding, "replace").decode(encoding), file=stream)
    print(question, end="", file=stream, flush=True)
    try:
        return input().strip()
    except EOFError:
        print(file=stream)
        return ""


def _say_no(asked: Any, text: str) -> int:
    print(text, file=sys.stderr if asked.json else sys.stdout)
    return 1


class _Ticker:
    """One line on the screen that says what is going on."""

    def __init__(self) -> None:
        self._on = sys.stderr.isatty()

    def __call__(self, progress: Progress) -> None:
        self.say(f"{progress.done} done, {progress.left} left: {progress.job.plugin} finished")

    def say(self, text: str = "") -> None:
        if self._on:
            print(f"\r\x1b[K{text}", end="", file=sys.stderr, flush=True)


# Commands


def _scan(workspace: Workspace, asked: Any) -> int:
    _require_tools(workspace)
    with ExitStack() as stack:
        files: list[tuple[str, BinaryIO]] = []
        for path in asked.path:
            if path == "-":
                files.append(("standard input", sys.stdin.buffer))
                continue
            file = stack.enter_context(_open_file(path))
            files.append((Path(path).name, file))
        case = workspace.open_case(files, printable(asked.title), asked.megabytes)
    return _work(workspace, case, asked, asked.password)


def _practice(workspace: Workspace, asked: Any) -> int:
    _require_tools(workspace)
    case, new = practice.start(workspace)
    if not new:
        number = show.case_name(case.id)
        print(
            f"Case {number} is your practice case already. To start afresh: deadduck purge"
            f" {number}, then deadduck practice",
            file=sys.stderr,
        )
    return _work(workspace, case, asked, again=not new)


def _open_file(path: str) -> BinaryIO:
    # Without O_NONBLOCK, opening a named pipe would wait forever.
    handle = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(handle).st_mode):
        os.close(handle)
        raise UsageError(f"{path} is not an ordinary file. Pack a folder into a ZIP first")
    return os.fdopen(handle, "rb")


def _require_tools(workspace: Workspace) -> None:
    if problem := workspace.missing_tool():
        raise UsageError(problem)


def _work(
    workspace: Workspace,
    case: Case,
    asked: Any,
    passwords: Sequence[str] = (),
    *,
    again: bool = False,
) -> int:
    limits = CaseLimits(asked.depth, asked.files, asked.megabytes, asked.minutes * 60)
    options = with_passwords({}, passwords)
    ticker = _Ticker()
    started = time.monotonic()
    number = show.case_name(case.id)
    try:
        ticker.say(f"Case {number}: identifying")
        early = workspace.scan(
            case, slow=False, again=again, limits=limits, options=options, report=ticker
        )
        if not asked.quick:
            result = report.headline(len(early.verdict.reasons_for))
            ticker.say()
            if not asked.json and workspace.db.count_jobs(case.id, JobState.WAITING):
                print(
                    f"Case {number}: {result} so far. The slower checks are running, and Ctrl-C"
                    " keeps what is finished.",
                    file=sys.stderr,
                )
            workspace.scan(case, slow=True, limits=limits, options=options, report=ticker)
    except KeyboardInterrupt:
        ticker.say()
        _print_case(workspace, case, asked)
        raise
    except (OSError, WorkerError, sqlite3.Error) as error:
        ticker.say()
        raise UsageError(f"{in_plain_words(error)}. Then run: deadduck resume {number}") from error
    ticker.say()
    return _print_case(workspace, case, asked, time.monotonic() - started)


def _resume(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    _require_tools(workspace)
    return _work(workspace, case, asked, again=True)


def _add_password(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    _require_tools(workspace)
    try:
        password = asked.password or getpass.getpass("Password: ")
    except EOFError:
        print(file=sys.stderr)
        password = ""
    if not password:
        raise UsageError("no password was given")
    return _work(workspace, case, asked, [password])


def _cases(workspace: Workspace, asked: Any) -> int:
    if asked.case is not None:
        case = _case(workspace, asked.case)
        return _print_case(workspace, case, asked)
    rows: list[dict[str, Any]] = []
    for case in workspace.db.cases():
        verdicts = workspace.db.verdicts(case.id)
        count = len(verdicts[-1].reasons_for) if verdicts else None
        created = case.created.isoformat()
        rows.append({"id": case.id, "title": case.title, "created": created, "to_check": count})
    if asked.json:
        _print_json(rows)
    else:
        if not rows:
            print("There is no case yet. To make one: deadduck scan FILE")
        for row in rows:
            result = report.headline(row["to_check"])
            number, title = show.case_name(row["id"]), printable(row["title"], 80)
            print(f"{number}  {row['created'][:10]}  {result:20}  {title}")
    return 0


def _show(workspace: Workspace, asked: Any) -> int:
    if found := re.fullmatch(r"[Ff]-?(\d{1,9})", asked.what):
        return _show_finding(workspace, int(found[1]), asked)
    if re.fullmatch(r"\d{1,5}", asked.what):
        case = _case(workspace, asked.what)
        code = _print_case(workspace, case, asked)
        view = workspace.overview(case)
        if view["findings"] and not asked.json:
            _print(["", "ALL FINDINGS", *show.findings(view)])
        return code
    return _show_file(workspace, _file(workspace, asked.what), asked)


def _show_finding(workspace: Workspace, number: int, asked: Any) -> int:
    run = workspace.db.run_of(number)
    if run is None:
        raise UsageError(f"there is no finding F-{number}")
    item = describe_finding(next(f for f in run.findings if f.id == number), run)
    if asked.json:
        _print_json(item)
        return 0
    cases = workspace.db.cases_with(run.artefact)
    name = next(
        (a.name for a in workspace.db.appearances(cases[0]) if a.artefact == run.artefact), ""
    )
    pieces = []
    for piece in item["evidence"]:
        start, length = piece["start"], piece.get("length")
        if piece["kind"] == EvidenceKind.OFFSET:
            data = workspace.store.read_part(run.artefact, start, min(length, show.SAMPLE))
            more = f", the first {show.SAMPLE} shown" if length > show.SAMPLE else ""
            pieces.append((f"offset {start:#x}, {length} bytes{more}", start, data))
        elif piece["kind"] == EvidenceKind.FUNCTION:
            pieces.append((f"function at {start:#x}", start, b""))
        elif piece["kind"] == EvidenceKind.EVENT:
            event = next(event for event in run.events if event.number == start)
            pieces.append((report.event_line(describe_event(event)), start, b""))
        else:
            pieces.append((f"{piece['kind']} {start}", start, b""))
    _print(show.finding(item, name, pieces))
    return 0


def _show_file(workspace: Workspace, sha256: str, asked: Any) -> int:
    case = workspace.db.case(workspace.db.cases_with(sha256)[-1])
    assert case is not None  # noqa: S101 - the database guarantees it
    view = workspace.overview(case)
    entry = next(file for file in view["files"] if file["sha256"] == sha256)
    if asked.json:
        runs = [run for run in view["runs"] if run["file"] == sha256]
        findings = [item for item in view["findings"] if item["file"] == sha256]
        _print_json({**entry, "case": case.id, "runs": runs, "findings": findings})
    else:
        _print(show.file(entry, view))
    return 0


def _tree(workspace: Workspace, asked: Any) -> int:
    view = workspace.overview(_case(workspace, asked.case))
    if asked.json:
        _print_json(view["files"])
    else:
        _print(show.tree(view))
    return 0


def _iocs(workspace: Workspace, asked: Any) -> int:
    view = workspace.overview(_case(workspace, asked.case))
    if view["practice"]:
        print(view["practice"], file=sys.stderr)  # apart from the list, which may go to a file
    if asked.json:
        hashes = [{"kind": "sha256", "value": file["sha256"], "seen": []} for file in view["files"]]
        _print_json(view["indicators"] + hashes)
    else:
        _print(show.indicators(view, raw=asked.raw))
    return 0


def _compare(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    relations = describe(workspace.db, related(workspace.db, case))
    if asked.json:
        _print_json(relations)
    else:
        _print(show.comparison(relations, workspace.overview(case)))
    return 0


def _search(workspace: Workspace, asked: Any) -> int:
    text = refanged(asked.text.strip())
    if len(text) < 3:
        raise UsageError("search for at least 3 characters")
    found = [
        dict(zip(("kind", "value", "file", "case"), row, strict=True))
        for row in workspace.db.search(text, MAX_FOUND + 1)
    ]
    if asked.json:
        _print_json({"found": found[:MAX_FOUND], "more": len(found) > MAX_FOUND})
    else:
        _print(show.found(found[:MAX_FOUND], more=len(found) > MAX_FOUND))
    return 0


def _export(workspace: Workspace, asked: Any) -> int:
    sha256 = _file(workspace, asked.file)
    workspace.store.export(sha256, asked.target)
    if asked.json:
        _print_json({"sha256": sha256, "target": str(asked.target), "password": "infected"})
    else:
        print(f"Wrote {asked.target}. This may be live malware. The password is: infected")
    return 0


def _decompile(workspace: Workspace, asked: Any) -> int:
    file = _file(workspace, asked.file)
    case = _case(workspace, str(workspace.db.cases_with(file)[-1]))
    _new_file(asked.target)
    _require_tools(workspace)
    workspace.readable(case, file)
    ticker = _Ticker()
    ticker.say(f"Case {show.case_name(case.id)}: taking the program apart")
    try:
        code = workspace.decompile(case, file, report=ticker)
    finally:
        ticker.say()
    if code is None:
        raise UsageError("this did not get its turn. Ask again to carry on")
    if code.file and asked.target:
        with asked.target.open("xb") as target:
            target.writelines(workspace.store.read(code.file))
    if asked.json:
        _print_json(
            {
                "case": case.id,
                "file": file,
                "code": code.file or None,
                "functions": code.found,
                "outcome": code.run.outcome.value,
                "message": code.run.message,
            }
        )
    else:
        _print(show.decompiled(code, asked.target))
    return 0 if code.file else 1


def _new_file(target: Path | None) -> None:
    if target and target.exists():
        raise UsageError(f"{target} exists already")


def _write_new(target: Path, text: str) -> None:
    with target.open("x", encoding="utf-8") as file:
        file.write(text)


def _draft_yara(workspace: Workspace, asked: Any) -> int:
    file = workspace.db.artefact(_file(workspace, asked.file))
    assert file is not None  # noqa: S101 - it was just found
    _new_file(asked.target)
    for folder in asked.harmless:
        if not folder.exists():
            raise UsageError(f"there is no folder {folder}")
    _require_tools(workspace)
    ticker = _Ticker()
    try:
        made = workspace.draft_yara(file, asked.harmless, ticker.say)
    finally:
        ticker.say()
    if asked.target:
        _write_new(asked.target, made.rule)
    if asked.json:
        _print_json(
            {
                "file": file.sha256,
                "rule": made.rule,
                "texts": [vars(text) for text in made.texts],
                "harmless_files": made.trial.files,
                "same_kind": made.trial.same_kind,
                "matched": made.trial.matched,
                "skipped": made.trial.skipped,
                "dropped_texts": made.dropped,
                "caution": made.caution,
            }
        )
    else:
        _print(show.yara_draft(made, asked.target))
    return 0


def _draft_sigma(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    harmless = [_case(workspace, number) for number in asked.harmless]
    if case.id in [other.id for other in harmless]:
        raise UsageError("a case cannot be its own harmless example")
    _new_file(asked.target)
    made = workspace.draft_sigma(case, harmless)
    text = "---\n".join(made.rules)
    if asked.target and made.rules:
        _write_new(asked.target, text)
    if asked.json:
        _print_json(
            {
                "case": case.id,
                "rules": list(made.rules),
                "harmless_events": made.events,
                "dropped_selections": made.dropped,
                "caution": made.caution if made.rules else "",
            }
        )
    else:
        _print(show.sigma_draft(made, text, asked.target))
    return 0 if made.rules else 1


def _report(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    target = asked.target or Path(f"deadduck-case-{show.case_name(case.id)}.html")
    # The same report as from the web interface, where the analyst writes and chooses.
    view = report.chosen(workspace.overview(case), workspace.db.notes(case.id))
    if target.suffix == ".json":
        content = as_json(view)
    elif target.suffix in (".html", ".htm"):
        content = report.html(view, workspace.store.read_part)
    else:
        raise UsageError("the report's name must end in .html or .json")
    _new_file(target)
    _write_new(target, content)
    if asked.json:
        chosen = {"left_out": view["left_out"], "notes": bool(view["notes"])}
        _print_json({"case": case.id, "report": str(target), **chosen})
    else:
        _print(show.reported(view, target))
    return 0


def _purge(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    number = show.case_name(case.id)
    if not asked.yes:
        if not sys.stdin.isatty():
            raise UsageError("purge cannot be undone. Add --yes to confirm")
        title = f"Case {number}  {printable(case.title, 80)}"
        lines = [title]
        if workspace.copies():
            lines.append("Copies of the whole database from an update go too, as it is in them.")
        question = "Delete this case and its samples for good? Type yes: "
        if _question(asked, lines, question) != "yes":
            return _say_no(asked, "Nothing was deleted.")
    removed = workspace.purge(case)
    if asked.json:
        _print_json({"case": case.id, "samples_deleted": removed})
    else:
        print(f"Case {number} is gone, with {show.files(removed)} that no other case has.")
    return 0


def _detonate(workspace: Workspace, asked: Any) -> int:
    file = _file(workspace, asked.file)
    made = plan(load(workspace.home), asked.network, asked.seconds, asked.machine or "")
    _require_person(asked, "approve this")
    case = workspace.db.cases_with(file)[-1]
    gate = Gate(workspace.db)
    request = gate.ask(case, file, Action.DETONATE, made, _who())
    code = _answer(workspace, request, asked)
    if gate.state(gate.request(request.id)) is State.WAITING:
        gate.decide(request.id, approve=False, who=_who())  # the one who asked said no
    return code


def _collect(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    _require_tools(workspace)
    waiting = [d for d in workspace.db.detonations(case.id) if d.state is DetonationState.RUNNING]
    if not waiting:
        raise UsageError(f"no sandbox run of case {asked.case} is waiting")
    cape = Cape(load(workspace.home))
    detonator = Detonator(workspace, cape, Gate(workspace.db), _who())
    return _results(workspace, detonator, waiting, asked)


def _results(
    workspace: Workspace, detonator: Detonator, started: Sequence[Detonation], asked: Any
) -> int:
    ticker = _Ticker()
    problems = []
    for detonation in started:
        try:
            outcome = detonator.wait(detonation, ticker.say)
        except SandboxError as error:
            ticker.say()
            problems.append(str(error))
            continue
        except KeyboardInterrupt:
            ticker.say()
            number = show.case_name(detonation.case_id)
            print(
                f"The sandbox carries on. To fetch the results: deadduck collect {number}",
                file=sys.stderr,
            )
            raise
        ticker.say()
        if outcome.detonation.state is DetonationState.FAILED:
            problems.append(f"the run failed in the sandbox: {outcome.detonation.message}")
        for missing in outcome.missing:
            print(f"The sandbox gave no {printable(missing, 300)}", file=sys.stderr)
    if len(problems) == len(started):
        raise SandboxError("; ".join(problems))
    for problem in problems:
        print(f"One run gave nothing: {printable(problem, 300)}", file=sys.stderr)
    case = _case(workspace, str(started[0].case_id))
    return _work(workspace, case, asked)


def _approvals(workspace: Workspace, asked: Any) -> int:
    gate = Gate(workspace.db)
    listed = [
        {**describe_request(request), "state": gate.state(request).value}
        for request in workspace.db.requests()
    ]
    if asked.json:
        _print_json(listed)
    else:
        _print(show.approvals(listed))
    return 0


def _approve(workspace: Workspace, asked: Any) -> int:
    gate = Gate(workspace.db)
    code = _answer(workspace, gate.request(asked.request), asked)
    if gate.state(gate.request(asked.request)) is State.WAITING:
        number = asked.request
        _say_no(asked, f"Request {number} still waits. To end it: deadduck refuse {number}")
    return code


def _answer(workspace: Workspace, request: Request, asked: Any) -> int:
    """Ask the analyst about a request, and carry it out if the answer is yes."""
    gate = Gate(workspace.db)
    settings = load(workspace.home)
    _require_tools(workspace)
    if not _confirmed(workspace, gate, request, asked):
        return _say_no(asked, "Nothing was sent.")
    cape = Cape(settings)
    cape.check()  # so that an approval is not used up for nothing
    approved = gate.decide(request.id, approve=True, who=_who())
    detonator = Detonator(workspace, cape, gate, _who())
    return _results(workspace, detonator, [detonator.start(approved)], asked)


def _confirmed(workspace: Workspace, gate: Gate, request: Request, asked: Any) -> bool:
    """Show the analyst what will happen, and ask. Only a person at a terminal can answer."""
    _require_person(asked, "approve this")
    names = [
        a.name for a in workspace.db.appearances(request.case_id) if a.artefact == request.artefact
    ]
    state = gate.state(request).value
    lines = show.request({**describe_request(request), "state": state}, names)
    word = "live" if request.plan.get("network") == "live" else "yes"
    return _question(asked, lines, f"Type {word} to approve: ") == word


def _require_person(asked: Any, act: str) -> None:
    # The question has to be on the screen, and with --json it does not go where the data goes.
    screen = sys.stderr if asked.json else sys.stdout
    if not (sys.stdin.isatty() and screen.isatty()):
        raise UsageError(f"only a person can {act}. Run it in a terminal, without a pipe")


def _refuse(workspace: Workspace, asked: Any) -> int:
    Gate(workspace.db).decide(asked.request, approve=False, who=_who())
    if asked.json:
        _print_json({"id": asked.request, "state": State.REFUSED.value})
    else:
        print(f"Request {asked.request} is refused.")
    return 0


def _share(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    _require_person(asked, "share a case")
    number = show.case_name(case.id)
    lines = [
        f"Case {number}  {printable(case.title, 80)}",
        "An AI program will read its findings, file names, texts from the samples and code.",
        "It may send them to the company that runs the AI. It never gets the samples themselves.",
    ]
    if _question(asked, lines, "Share this case? Type yes: ") != "yes":
        return _say_no(asked, "Nothing was shared.")
    workspace.db.share(case.id, _who())
    if asked.json:
        _print_json({"case": case.id, "shared": True})
        return 0
    print(f"Case {number} is shared. To stop: deadduck unshare {number}")
    return 0


def _unshare(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    workspace.db.unshare(case.id)
    if asked.json:
        _print_json({"case": case.id, "shared": False})
        return 0
    print(f"Case {show.case_name(case.id)} is not shared. What an AI has read, it may have kept.")
    return 0


def _suggestions(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    known = {made.id for made in workspace.db.suggestions(case.id)}
    if wrong := [n for n in (*asked.accept, *asked.dismiss) if n not in known]:
        raise UsageError(f"case {asked.case} has no suggestion {wrong[0]}")
    if asked.accept or asked.dismiss:
        _require_person(asked, "judge a suggestion")
    for numbers, answer in ((asked.accept, Answer.ACCEPTED), (asked.dismiss, Answer.DISMISSED)):
        for number in numbers:
            workspace.db.decide_suggestion(number, answer, _who())
    made = [describe_suggestion(item) for item in workspace.db.suggestions(case.id)]
    if asked.json:
        _print_json(made)
    else:
        _print(show.suggestions(made))
    return 0


def _explain(workspace: Workspace, asked: Any) -> int:
    case = _case(workspace, asked.case)
    settings = models.load(workspace.home)
    ticker = _Ticker()
    ticker.say(f"Case {show.case_name(case.id)}: waiting for {printable(settings.name, 60)}")
    try:
        made = explain(workspace, case, settings)
    finally:
        ticker.say()
    kept = [describe_suggestion(item) for item in made.kept]
    if asked.json:
        _print_json(
            {
                "suggestions": kept,
                "thrown_away": list(made.thrown_away),
                "not_shown_to_the_model": made.left_out,
                "orders_to_an_ai": made.orders,
            }
        )
    else:
        _print(show.explained(made, kept, case.id))
    return 0 if kept else 1


def _mcp(workspace: Workspace, asked: Any) -> int:
    for folder in asked.harmless:
        if not folder.exists():
            raise UsageError(f"there is no folder {folder}")
    home = workspace.home
    source, target = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr  # Nothing but messages may go to the AI program.
    desk = Desk(lambda: Workspace(home), asked.harmless)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        tools = desk.tools()
        McpServer(tools, INSTRUCTIONS, lambda text: print(text, file=sys.stderr)).serve(
            source, target
        )
    finally:
        desk.close()
        sys.stdout = sys.__stdout__
    return 0


def _who() -> str:
    try:
        return f"{getpass.getuser()} (command line)"
    except (KeyError, OSError):
        return "somebody at the command line"


def _team(workspace: Workspace, asked: Any) -> int:
    if TEAM not in chosen_extras():
        raise UsageError(
            f"team functions are off in the beta. To try them, set {OPTIONAL}={TEAM}. See"
            " docs/team.md"
        )
    team = Team(workspace.db)
    action: str = asked.team
    if action == "serve":
        return _serve(workspace, asked)
    if action == "postgres":
        return _postgres(workspace, asked)
    if action == "journal":
        entries = [describe_entry(entry) for entry in workspace.db.journal(asked.last)]
        _print_json(entries) if asked.json else _print(show.journal(entries))
        return 0
    if action == "list":
        people = [
            {**describe_user(user), "cases": len(team.rights(user))}
            for user in workspace.db.users()
        ]
        _print_json(people) if asked.json else _print(show.people(people))
        return 0
    if action in ("give", "take"):
        cases = [_case(workspace, number) for number in asked.case]
        user, access = team.user(asked.name), asked.access if action == "give" else None
        for case in cases:
            team.give(case.id, user, Access(access) if access else None)
            workspace.db.note(_who(), given(user, access), case.id)
            if not asked.json:
                print(f"Case {show.case_name(case.id)}: {given(user, access)}.")
        if asked.json:
            _print_json({"name": user.name, "cases": [case.id for case in cases]})
        return 0
    code = ""
    if action == "add":
        user, code = team.add(asked.name, Role.READER if asked.reader else Role.ANALYST)
        done = f"made the account {user.name} ({user.role})"
    else:
        user = team.user(asked.name)
        if action == "reset":
            code = team.new_code(user)
            done = f"gave {user.name} a new code"
        else:
            team.switch(user, on=action == "on")
            done = f"switched {user.name} {action}"
    workspace.db.note(_who(), done)
    if asked.json:
        _print_json({"name": user.name, **({"code": code} if code else {})})
        return 0
    print(f"{done[0].upper()}{done[1:]}.")
    if code:
        print(f"\nCode to choose a password with, for one day and one time:\n\n    {code}\n")
        print("Give it to them in a way that nobody else can read.")
    return 0


def _postgres(workspace: Workspace, asked: Any) -> int:
    if address_in(workspace.home):
        raise UsageError(f"the cases are in PostgreSQL already. See {workspace.home / SETTINGS}")
    key = load_key(workspace.home / "key", workspace.home / "samples")
    workspace.db.close()
    cases = move(workspace.home, asked.address, owner_of(key))
    old = workspace.home / "cases-before-postgres.db"
    if asked.json:
        _print_json({"cases": cases, "old_file": str(old)})
        return 0
    moved = f"{cases} case{'' if cases == 1 else 's'}"
    print(f"Moved {moved}. DeadDuck uses PostgreSQL from now on.")
    print("Start every DeadDuck that is still running again, or it will not see new cases.")
    print(f"The old file is now {old}. Delete it once")
    print("everything works, because it still holds what you delete from now on.")
    return 0


def _serve(workspace: Workspace, asked: Any) -> int:
    if not HOST_NAME.fullmatch(asked.name):
        raise UsageError("the name must look like deadduck.example or deadduck.example:8443")
    if asked.behind_proxy == bool(asked.certificate and asked.key):
        raise UsageError("give --certificate and --key, or else --behind-proxy. See docs/team.md")
    host, port = asked.listen or (("127.0.0.1", 8080) if asked.behind_proxy else ("0.0.0.0", 443))  # noqa: S104
    try:
        context = None if asked.behind_proxy else encryption(asked.certificate, asked.key)
        home = workspace.home
        name = asked.name
        if context and port != 443 and ":" not in name:
            name = f"{name}:{port}"
        server = TeamServer(lambda: Workspace(home), name, host, port, context)
    except ValueError as error:
        raise UsageError(str(error)) from None
    except OSError as error:
        raise UsageError(error_at(port, error)) from None
    lost = [case for case in workspace.db.cases() if not workspace.db.members(case.id)]
    with server:
        if asked.json:
            print(json.dumps({"address": server.address()}), flush=True)
            _run(server)
            return 0
        print(f"DeadDuck is open at {server.address()} for everybody with an account.")
        if not workspace.db.users():
            print("Nobody has one yet. To make one: deadduck team add NAME")
        if lost:
            print(f"Cases that belong to nobody: {len(lost)}.", end=" ")
            print("To give one: deadduck team give NAME CASE")
        print("Press Ctrl-C here to stop.", flush=True)
        _run(server)
    return 0


def error_at(port: int, error: OSError) -> str:
    """What went wrong while opening a port, or while reading a file, which names itself."""
    words = in_plain_words(error)
    return words if error.filename else f"port {port}: {words}"


def _run(server: Server) -> None:
    # A plain "kill" stops it as cleanly as Ctrl-C does.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.", file=sys.stderr)


def _gui(workspace: Workspace, asked: Any) -> int:
    home = workspace.home
    try:
        opened = Server(lambda: Workspace(home), asked.port)
    except OSError as error:
        raise UsageError(error_at(asked.port, error)) from None
    with opened as server:
        if asked.json:
            print(json.dumps({"address": server.address()}), flush=True)
        else:
            print(f"DeadDuck is open at {server.address()}\n")
            print("That address lets anyone on this computer in, so keep it to yourself.")
            print("Press Ctrl-C here to stop.", flush=True)
        if not asked.no_browser:
            threading.Thread(target=webbrowser.open, args=[server.first_address()]).start()
        _run(server)
    return 0


def _plugins(workspace: Workspace, asked: Any) -> int:
    rows = [
        {
            "name": plugin.name,
            "version": plugin.version,
            "accepts": list(plugin.accepts),
            "slow": plugin.slow,
            "on_request": plugin.on_request,
            "licence": plugin.licence,
        }
        for plugin in workspace.plugins
    ]
    if asked.json:
        _print_json(rows)
    else:
        for plugin in workspace.plugins:
            slow = "  (slower check)" if plugin.slow else ""
            if plugin.on_request:
                slow = "  (only when asked)"
            print(f"{plugin.name:16} {plugin.version:8} {', '.join(plugin.accepts)}{slow}")
    return 0


def _doctor(workspace: Workspace, asked: Any) -> int:
    good = True
    rows = []
    for check in examine(workspace.home, workspace.plugins, workspace.analyser.runner):
        good = good and (check.ok or not check.required)
        if asked.json:
            rows.append(vars(check))
            continue
        _print(show.check(check, colour=_colour()))
        sys.stdout.flush()  # the next check can take a while
    if asked.json:
        _print_json({"ready": good, "checks": rows})
    else:
        print("\nDeadDuck is ready." if good else "\nDeadDuck cannot analyse files yet.")
    return 0 if good else 1


COMMANDS = {
    "scan": _scan,
    "practice": _practice,
    "resume": _resume,
    "add-password": _add_password,
    "case": _cases,
    "show": _show,
    "tree": _tree,
    "iocs": _iocs,
    "compare": _compare,
    "search": _search,
    "export": _export,
    "decompile": _decompile,
    "draft-yara": _draft_yara,
    "draft-sigma": _draft_sigma,
    "report": _report,
    "detonate": _detonate,
    "collect": _collect,
    "approvals": _approvals,
    "approve": _approve,
    "refuse": _refuse,
    "share": _share,
    "unshare": _unshare,
    "suggestions": _suggestions,
    "explain": _explain,
    "mcp": _mcp,
    "purge": _purge,
    "gui": _gui,
    "team": _team,
    "plugins": _plugins,
    "doctor": _doctor,
}


if __name__ == "__main__":
    raise SystemExit(main())
