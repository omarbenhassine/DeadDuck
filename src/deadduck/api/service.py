"""What the web interface can ask for. Every answer is plain data or bytes to save.

Texts in the answers come from samples. The interface shows them only as text.
"""

import json
import re
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, BinaryIO

from deadduck import __version__
from deadduck.api.work import Line, Opener
from deadduck.cli.doctor import examine
from deadduck.core import report, stix
from deadduck.core.code import Code, all_code
from deadduck.core.compare import describe, related
from deadduck.core.model import Answer, Case, JobState, Notes
from deadduck.core.overview import as_json, describe_suggestion
from deadduck.core.schedule import CaseLimits
from deadduck.core.text import printable, refanged
from deadduck.core.workspace import UnfitError, Workspace

MB = 1024 * 1024
MAX_JSON = MB
MAX_PART = MB
MAX_FILES = 200  # in one upload
MAX_FOUND = 200
MAX_NOTES = 50_000
JUDGE = "the analyst (web interface)"


class Problem(Exception):
    """An answer that says why something cannot be done."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Saved:
    """An answer to be saved as a file, which a browser must never open by itself."""

    name: str
    content: bytes


@dataclass
class Request:
    query: dict[str, str]
    body: BinaryIO
    length: int

    def json(self) -> dict[str, Any]:
        if self.length > MAX_JSON:
            raise Problem(413, "that is too much text")
        return _object(self.body.read(self.length))

    def number(self, name: str, default: int) -> int:
        text = self.query.get(name, str(default))
        if not re.fullmatch(r"\d{1,15}", text):
            raise Problem(400, f"{name} must be a number")
        return int(text)


def _object(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data or b"{}")
    except (ValueError, RecursionError):
        raise Problem(400, "the request is not valid JSON") from None
    if not isinstance(value, dict):
        raise Problem(400, "the request must be a JSON object")
    return value


def _texts(value: object, longest: int = 1000) -> list[str]:
    """A list of texts from a request."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 100:
        raise Problem(400, "a short list of texts was expected")
    if not all(isinstance(item, str) and 0 < len(item) <= longest for item in value):
        raise Problem(400, "a short list of texts was expected")
    return value


def _place(code: Code | None, finding: int) -> dict[str, Any] | None:
    """Where the first function that a finding is about stands in the code."""
    for function in code.functions if code else ():
        if code and code.file and finding in function.findings:
            return {"file": code.file, "start": function.start, "length": function.length}
    return None


class _Part:
    """The next ``size`` bytes of an upload, as a file of its own."""

    def __init__(self, source: BinaryIO, size: int) -> None:
        self._source = source
        self.left = size

    def read(self, size: int = -1) -> bytes:
        wanted = self.left if size < 0 else min(size, self.left)
        data = self._source.read(wanted) if wanted else b""
        if len(data) < wanted:
            raise Problem(400, "the upload was cut off")
        self.left -= len(data)
        return data


class Service:
    def __init__(self, opener: Opener, line: Line) -> None:
        self._open = opener
        self._line = line
        self.routes: list[tuple[str, re.Pattern[str], Callable[..., Any]]] = [
            (method, re.compile(pattern), function)
            for method, pattern, function in (
                ("GET", "/status", self.status),
                ("GET", "/health", self.health),
                ("GET", "/plugins", self.plugins),
                ("GET", "/search", self.search),
                ("GET", "/cases", self.cases),
                ("POST", "/cases", self.new_case),
                ("GET", r"/cases/(?P<case>\d{1,9})", self.case),
                ("DELETE", r"/cases/(?P<case>\d{1,9})", self.delete),
                ("GET", r"/cases/(?P<case>\d{1,9})/state", self.state),
                ("POST", r"/cases/(?P<case>\d{1,9})/scan", self.scan),
                ("POST", r"/cases/(?P<case>\d{1,9})/stop", self.stop),
                ("GET", r"/cases/(?P<case>\d{1,9})/related", self.related),
                ("GET", r"/cases/(?P<case>\d{1,9})/behaviour", self.behaviour),
                ("GET", r"/cases/(?P<case>\d{1,9})/runs/(?P<file>[0-9a-f]{64})", self.runs),
                (
                    "POST",
                    r"/cases/(?P<case>\d{1,9})/decompile/(?P<file>[0-9a-f]{64})",
                    self.decompile,
                ),
                ("GET", r"/cases/(?P<case>\d{1,9})/code/(?P<file>[0-9a-f]{64})", self.code),
                (
                    "PUT",
                    r"/cases/(?P<case>\d{1,9})/suggestions/(?P<number>\d{1,9})",
                    self.judge,
                ),
                ("GET", r"/cases/(?P<case>\d{1,9})/notes", self.notes),
                ("PUT", r"/cases/(?P<case>\d{1,9})/notes", self.save_notes),
                ("GET", r"/cases/(?P<case>\d{1,9})/report\.(?P<kind>html|json|stix)", self.report),
                ("GET", r"/files/(?P<file>[0-9a-f]{64})/bytes", self.part),
                ("GET", r"/files/(?P<file>[0-9a-f]{64})/find", self.find),
                ("POST", r"/files/(?P<file>[0-9a-f]{64})/export", self.export),
            )
        ]

    def answer(self, method: str, path: str, request: Request) -> Any:
        known = False
        for allowed, pattern, function in self.routes:
            if found := pattern.fullmatch(path):
                known = True
                if allowed == method:
                    with self._open() as workspace:
                        return function(workspace, request, **found.groupdict())
        raise Problem(405, "not possible here") if known else Problem(404, "there is nothing here")

    # The program itself

    def status(self, workspace: Workspace, request: Request) -> Any:
        return {
            "deadduck": __version__,
            "problem": workspace.missing_tool(),
            "max_mb": CaseLimits().total_mb,
            "max_files": MAX_FILES,
        }

    def health(self, workspace: Workspace, request: Request) -> Any:
        checks = examine(workspace.home, workspace.plugins, workspace.analyser.runner)
        return [vars(check) for check in checks]

    def plugins(self, workspace: Workspace, request: Request) -> Any:
        return [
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

    def search(self, workspace: Workspace, request: Request) -> Any:
        text = refanged(request.query.get("text", "").strip())
        if not 3 <= len(text) <= 1000:
            raise Problem(400, "search for at least 3 characters")
        rows = workspace.db.search(text, MAX_FOUND + 1)
        names = ("kind", "value", "file", "case")
        found = [dict(zip(names, row, strict=True)) for row in rows[:MAX_FOUND]]
        return {"found": found, "more": len(rows) > MAX_FOUND}

    # Cases

    def _case(self, workspace: Workspace, number: str) -> Case:
        case = workspace.db.case(int(number))
        if case is None:
            raise Problem(404, f"there is no case {int(number)}")
        return case

    def _idle_case(self, workspace: Workspace, number: str) -> Case:
        case = self._case(workspace, number)
        if self._line.busy(case.id):
            raise Problem(409, "this case is being worked on. Stop that first")
        return case

    def cases(self, workspace: Workspace, request: Request) -> Any:
        return [self._listed(workspace, case) for case in reversed(workspace.db.cases())]

    def _listed(self, workspace: Workspace, case: Case) -> dict[str, Any]:
        verdicts = workspace.db.verdicts(case.id)
        last = verdicts[-1] if verdicts else None
        return {
            "id": case.id,
            "title": case.title,
            "created": case.created.isoformat(),
            "verdict": last.result.value if last else None,
            "confidence": last.confidence.value if last else None,
            "not_checked": len(last.not_checked) if last else 0,
            "files": workspace.db.count_files(case.id),
            **self._progress(workspace, case),
        }

    def _progress(self, workspace: Workspace, case: Case) -> dict[str, Any]:
        unfinished = workspace.db.count_jobs(
            case.id, JobState.WAITING, JobState.RUNNING, JobState.CANCELLED
        )
        never = not workspace.db.count_jobs(case.id, *JobState)
        state = self._line.state(case.id)
        return {"work": asdict(state), "unfinished": bool(unfinished) or never}

    def new_case(self, workspace: Workspace, request: Request) -> Any:
        """One line of JSON that lists the files, followed by their contents."""
        head = request.body.readline(min(MAX_JSON, request.length))
        if not head.endswith(b"\n"):
            raise Problem(400, "the request does not begin with a list of files")
        asked = _object(head)
        listed = asked.get("files")
        if not isinstance(listed, list) or not 0 < len(listed) <= MAX_FILES:
            raise Problem(400, f"between 1 and {MAX_FILES} files were expected")
        title, passwords = asked.get("title", ""), _texts(asked.get("passwords"))
        if not isinstance(title, str) or len(title) > 300:
            raise Problem(400, "the title is too long")
        parts = []
        for entry in listed:
            name = entry.get("name") if isinstance(entry, dict) else None
            size = entry.get("size") if isinstance(entry, dict) else None
            if not isinstance(name, str) or type(size) is not int or size < 0:
                raise Problem(400, "every file needs a name and a size")
            parts.append((name[:1000] or "unnamed", size))
        if sum(size for _, size in parts) != request.length - len(head):
            raise Problem(400, "the sizes of the files do not fit the upload")
        # The parts are read one after the other, in this order, by ``open_case``.
        sources: Any = [(name, _Part(request.body, size)) for name, size in parts]
        case = workspace.open_case(sources, printable(title))
        self._line.add(case, quick=asked.get("quick") is True, passwords=passwords)
        return self._listed(workspace, case)

    def case(self, workspace: Workspace, request: Request, case: str) -> Any:
        found = self._case(workspace, case)
        view = workspace.overview(found)
        # What the plugins noted can be large, so it is asked for one file at a time.
        view["runs"] = [
            {name: value for name, value in run.items() if name not in ("facts", "settings")}
            for run in view["runs"]
        ]
        view["events"] = sum(len(group["events"]) for group in view.pop("behaviour"))  # large too
        code = all_code(workspace.db, found.id)
        for finding in view["findings"] if code else ():
            finding["code"] = _place(code.get(finding["file"]), finding["id"])
        return {**view, **self._progress(workspace, found)}

    def state(self, workspace: Workspace, request: Request, case: str) -> Any:
        return self._progress(workspace, self._case(workspace, case))

    def runs(self, workspace: Workspace, request: Request, case: str, file: str) -> Any:
        view = workspace.overview(self._case(workspace, case))
        return [run for run in view["runs"] if run["file"] == file]

    def behaviour(self, workspace: Workspace, request: Request, case: str) -> Any:
        """What samples did when they ran, for each report of it."""
        return workspace.overview(self._case(workspace, case))["behaviour"]

    def related(self, workspace: Workspace, request: Request, case: str) -> Any:
        return describe(workspace.db, related(workspace.db, self._case(workspace, case)))

    def scan(self, workspace: Workspace, request: Request, case: str) -> Any:
        asked = request.json()
        found = self._idle_case(workspace, case)
        self._line.add(
            found, quick=asked.get("quick") is True, passwords=_texts(asked.get("passwords"))
        )
        return self._progress(workspace, found)

    def decompile(self, workspace: Workspace, request: Request, case: str, file: str) -> Any:
        """Take one program apart, which nothing but this request starts."""
        found = self._idle_case(workspace, case)
        try:
            workspace.readable(found, file)
        except UnfitError as error:
            raise Problem(400, str(error)) from None
        self._line.decompile(found, file)
        return self._progress(workspace, found)

    def code(self, workspace: Workspace, request: Request, case: str, file: str) -> Any:
        """The functions of a program, if it was taken apart, or else whether it can be."""
        found = self._case(workspace, case)
        code = all_code(workspace.db, found.id).get(file)
        if code:
            return {
                "possible": True,
                "file": code.file or None,
                "message": code.run.message,
                "found": code.found,
                "functions": [asdict(function) for function in code.functions],
            }
        try:
            workspace.readable(found, file)
        except UnfitError:
            return {"possible": False}
        return {"possible": True}

    def stop(self, workspace: Workspace, request: Request, case: str) -> Any:
        found = self._case(workspace, case)
        self._line.stop(found.id)
        return self._progress(workspace, found)

    def delete(self, workspace: Workspace, request: Request, case: str) -> Any:
        found = self._idle_case(workspace, case)
        removed = workspace.purge(found)
        self._line.forget(found.id)
        return {"case": found.id, "samples_deleted": removed}

    def judge(self, workspace: Workspace, request: Request, case: str, number: str) -> Any:
        """What the analyst says to something that an AI suggested."""
        found = self._case(workspace, case)
        state = request.json().get("state")
        if state not in [answer.value for answer in Answer]:
            raise Problem(400, "state must be waiting, accepted or dismissed")
        if int(number) not in {made.id for made in workspace.db.suggestions(found.id)}:
            raise Problem(404, f"this case has no suggestion {int(number)}")
        workspace.db.decide_suggestion(int(number), Answer(state), JUDGE)
        return [describe_suggestion(made) for made in workspace.db.suggestions(found.id)]

    # Reports

    def notes(self, workspace: Workspace, request: Request, case: str) -> Any:
        return asdict(workspace.db.notes(self._case(workspace, case).id))

    def save_notes(self, workspace: Workspace, request: Request, case: str) -> Any:
        asked = request.json()
        found = self._case(workspace, case)
        text, left_out = asked.get("text", ""), asked.get("left_out", [])
        if not isinstance(text, str) or len(text) > MAX_NOTES:
            raise Problem(400, f"notes can have up to {MAX_NOTES} characters")
        if not isinstance(left_out, list) or not all(type(number) is int for number in left_out):
            raise Problem(400, "left_out must list the numbers of findings")
        clean = text.encode(errors="replace").decode()
        workspace.db.save_notes(found.id, Notes(clean, tuple(sorted(set(left_out)))))
        return asdict(workspace.db.notes(found.id))

    def report(self, workspace: Workspace, request: Request, case: str, kind: str) -> Any:
        found = self._case(workspace, case)
        view = report.chosen(workspace.overview(found), workspace.db.notes(found.id))
        name = f"deadduck-case-{found.id:04}"
        if kind == "html":
            content = report.html(view, workspace.store.read_part)
            return Saved(f"{name}.html", content.encode())
        if kind == "json":
            return Saved(f"{name}.json", as_json(view).encode())
        return Saved(f"{name}-stix.json", as_json(stix.bundle(view)).encode())

    # Files

    def _file(self, workspace: Workspace, file: str) -> str:
        if workspace.db.artefact(file) is None:
            raise Problem(404, "there is no such file")
        return file

    def part(self, workspace: Workspace, request: Request, file: str) -> Any:
        """Some bytes of a file, for the evidence viewer."""
        start, length = request.number("start", 0), request.number("length", 4096)
        if length > MAX_PART:
            raise Problem(400, f"ask for at most {MAX_PART} bytes at once")
        content = workspace.store.read_part(self._file(workspace, file), start, length)
        return Saved("part.bin", content)

    def find(self, workspace: Workspace, request: Request, file: str) -> Any:
        """Where a text, or bytes written as ``hex:4d 5a``, comes next."""
        text = request.query.get("text", "")
        if not 0 < len(text) <= 1000:
            raise Problem(400, "there is nothing to find")
        exact = text.startswith("hex:")
        if exact:
            try:
                wanted = [bytes.fromhex(text[4:])]
            except ValueError:
                raise Problem(400, "write bytes like this: hex:4d 5a 90") from None
        else:
            clean = text.encode(errors="replace").decode()
            wanted = [clean.encode(), clean.encode("utf-16-le")]
        place = workspace.store.find(
            self._file(workspace, file), wanted, request.number("start", 0), exact=exact
        )
        return {"start": place[0], "length": place[1]} if place else {"start": None}

    def export(self, workspace: Workspace, request: Request, file: str) -> Any:
        """The file in a ZIP with the password: infected."""
        sha256 = self._file(workspace, file)
        with tempfile.TemporaryDirectory(prefix=".export-", dir=workspace.home) as folder:
            target = Path(folder) / "sample.zip"
            workspace.store.export(sha256, target)
            return Saved(f"{sha256[:16]}.zip", target.read_bytes())
