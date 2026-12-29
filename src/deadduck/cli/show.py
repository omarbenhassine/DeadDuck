"""Prints cases, files and findings. Everything from a sample goes through ``printable``."""

import json
import textwrap
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

from deadduck.ai.explain import Explained
from deadduck.cli.doctor import Check
from deadduck.core import report
from deadduck.core.code import Code
from deadduck.core.sigma_draft import SigmaDraft
from deadduck.core.text import defanged, printable
from deadduck.core.yara_draft import YaraDraft

# Numbers of the terminal's own palette, so that they fit a light and a dark window. Only the orange
# is fixed, and it is dark enough to be read on white.
RED, YELLOW, CYAN, BOLD, ORANGE = "31", "33", "36", "1", "38;5;130"
SOME, NOTHING = "33;1", "35;1"
SEVERITIES = {"high": RED, "medium": YELLOW}
WIDTH = 72
SAMPLE = 256  # bytes of evidence to show
LINKS = 12  # things in common to show for each case


def case_name(number: int) -> str:
    return f"{number:04}"


type Paint = Callable[[str, str], str]
"""Gives a text a colour. It must run after ``printable``, which would spell the colour out."""


def painter(colour: bool) -> Paint:
    if colour:
        return lambda code, text: f"\x1b[{code}m{text}\x1b[0m" if code else text
    return lambda _, text: text


def size(count: int) -> str:
    amount = float(count)
    for unit in ("bytes", "KB", "MB"):
        if amount < 1024:
            return f"{amount:.0f} {unit}" if unit == "bytes" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} GB"


def decompiled(code: Code, target: Path | None) -> Iterator[str]:
    """What came of taking a program apart."""
    if code.file:
        ending = "" if code.found == 1 else "es" if code.part == "class" else "s"
        yield (
            f"Took apart {code.found} {code.part}{ending}."
            f" The code is a file of the case now: {code.file[:12]}"
        )
        yield f"Wrote {target}" if target else "To read it: deadduck gui"
    else:
        yield "There is no code to read."
    if code.run.message:
        yield f"  ! {printable(code.run.message, 300)}"


def yara_draft(made: YaraDraft, target: Path | None) -> Iterator[str]:
    """The rule, and what the trial says about it."""
    yield from () if target else [*made.rule.splitlines(), ""]
    trial = made.trial
    yield f"Harmless files tried: {trial.files}. Matched: {trial.matched}"
    if made.dropped:
        yield f"Left out {some(made.dropped, 'text')} that harmless files also have"
    if trial.skipped:
        yield f"  ! {files(trial.skipped)} could not be tried"
    if made.caution:
        yield f"  ! {made.caution}. To add some: --harmless FOLDER"
    yield f"Wrote {target}. It is a draft: read it first" if target else "This is a draft."


def sigma_draft(made: SigmaDraft, text: str, target: Path | None) -> Iterator[str]:
    if not made.rules:
        yield "Nothing to draft from: no finding points to something that a sandbox recorded"
        if made.dropped:
            yield f"Left out {some(made.dropped, 'part')}, because harmless programs do the same"
        return
    yield from () if target else [*text.splitlines(), ""]
    yield f"Rules: {len(made.rules)}. Tried on {some(made.events, 'event')} of harmless programs"
    if made.dropped:
        yield f"Left out {some(made.dropped, 'part')} that harmless programs also match"
    if made.caution:
        yield f"  ! {made.caution}. To add one: --harmless CASE"
    yield f"Wrote {target}. It is a draft: read it first" if target else "This is a draft."


def explained(made: Explained, kept: Sequence[dict[str, Any]], case: int) -> Iterator[str]:
    """What the model claimed, and what became of the rest."""
    if made.orders:
        yield "  ! Something in this case reads like orders to an AI. Doubt what follows."
    if kept:
        yield from suggestions(kept)
        yield f"To judge them: deadduck suggestions {case} --accept NUMBER --dismiss NUMBER"
    else:
        yield "The model said nothing that can be kept."
    if made.thrown_away:
        yield f"Claims thrown away: {len(made.thrown_away)}, for example: {made.thrown_away[0]}"
    if made.left_out:
        yield f"  ! The model did not see {made.left_out} findings and events. There were too many"


def suggestions(made: Sequence[dict[str, Any]]) -> Iterator[str]:
    """What an AI claims, always marked as that."""
    if not made:
        yield "No AI has suggested anything about this case."
    for item in made:
        if item["state"] == "waiting":
            state = "AI suggestion, unconfirmed"
        else:
            state = f"AI suggestion, {item['state']} by {printable(item['decided_by'], 60)}"
        yield f"{item['id']:>4}  {state}"
        yield f"      {printable(item['claim'], 500)}"
        yield f"      rests on {', '.join(item['cites'])}, from {printable(item['source'], 80)}"


def files(count: int) -> str:
    return some(count, "file")


def some(count: int, what: str) -> str:
    return f"{count} {what}{'' if count == 1 else 's'}"


def reported(view: dict[str, Any], target: Path) -> Iterator[str]:
    """Where the report is, and what the analyst's choices in the web interface did to it."""
    yield f"Wrote {target}"
    if view["notes"]:
        yield "It has your notes."
    if out := view["left_out"]:
        yield f"It leaves out {some(out, 'finding')}, as you chose in the web interface."


def claim(finding: dict[str, Any]) -> str:
    """What a finding says, without the name of the rule, which ``show F-12`` gives."""
    text = finding["claim"]
    if finding["origin"] == "rule" and text.endswith("]"):
        text = text.rpartition(" [")[0]
    return printable(text, 100)


def summary(view: dict[str, Any], *, colour: bool, seconds: float | None = None) -> Iterator[str]:
    """What stands out in a case, what was not checked, and what to do next."""
    case, about = view["case"], view["summary"]
    time = "" if seconds is None else f"   {seconds:.0f} s"
    count = files(len(view["files"]))
    paint = painter(colour)
    title = paint(BOLD, printable(case["title"], 60))
    yield f"Case {case_name(case['id'])}   {title}   {count}{time}"
    if view["practice"]:
        yield ""
        yield from textwrap.wrap(f"NOTE    {view['practice']}", 86, subsequent_indent=" " * 8)
    sign, code = ("▲", SOME) if about["to_check"] else ("?", NOTHING)
    yield ""
    yield f"RESULT  {paint(code, f'{sign} {report.headline(len(about["to_check"]))}')}"
    yield f"        {report.meaning(about)}"
    yield f"        {view['no_verdict']}"
    if view["experimental"]:
        yield f"        Experimental, hardly tried so far: {', '.join(view['experimental'])}"
    known = {finding["id"]: finding for finding in view["findings"]}
    for sign, code, reasons in (
        ("+", RED, about["to_check"]),
        ("-", CYAN, about["reassuring"]),
    ):
        for number in reasons:
            finding = known[number]
            severity = paint(SEVERITIES.get(finding["severity"], ""), finding["severity"])
            yield f"  {paint(code, sign)} {claim(finding):{WIDTH}}  F-{number:<4}  {severity}"
    if about["not_checked"]:
        yield ""
        yield "NOT CHECKED"
        mark = paint(YELLOW, "!")
        yield from (f"  {mark} {printable(line, 300)}" for line in about["not_checked"])
    if view["detonations"]:
        yield ""
        yield "SANDBOX"
        yield from sandbox(view)
    if waiting := sum(item["state"] == "waiting" for item in view["suggestions"]):
        yield ""
        read = f"deadduck suggestions {case_name(case['id'])}"
        yield f"AI SUGGESTIONS, UNCONFIRMED: {waiting}. Read them: {read}"
    if step := next_step(view):
        yield ""
        yield f"NEXT  {paint(ORANGE, step)}"


def sandbox(view: dict[str, Any]) -> Iterator[str]:
    case = case_name(view["case"]["id"])
    for item in view["detonations"]:
        plan = item["plan"]
        state = {
            "running": f"not fetched yet, run: deadduck collect {case}",
            "failed": f"failed: {printable(item['message'], 100)}",
        }.get(item["state"], "finished")
        yield f"  {item['file'][:12]}  {plan['seconds']} s, network {plan['network']}, {state}"
        if item["other_networks"]:
            networks = printable(", ".join(item["other_networks"]), 100)
            yield f"  ! The report names a network that nobody approved: {networks}"


def next_step(view: dict[str, Any]) -> str:
    case, about = case_name(view["case"]["id"]), view["summary"]
    reasons = about["to_check"]
    return {
        "password": f"deadduck add-password {case}",
        "continue": f"deadduck resume {case}",
        "read": f"deadduck show F-{reasons[0]}" if reasons else "",
        "limits": f"deadduck resume {case} with higher limits, see deadduck resume --help",
        "retry": f"deadduck doctor, then deadduck resume {case}",
        "manual": f"deadduck tree {case}, then look at the listed files by hand",
        "none": "",
    }[about["next"]]


def check(item: Check, *, colour: bool) -> Iterator[str]:
    """One line of ``deadduck doctor``, and below it how to fix what is wrong."""
    if item.ok:
        sign, code = "✓", CYAN
    else:
        sign, code = ("×", RED) if item.required else ("!", YELLOW)
    yield f"  {painter(colour)(code, sign)} {item.name:16} {printable(item.detail, 500)}"
    if not item.ok:
        yield f"{'':21}{item.fix}"


def findings(view: dict[str, Any]) -> Iterator[str]:
    names = {file["sha256"]: file["found"][0]["name"] for file in view["files"]}
    order = {name: place for place, name in enumerate(report.SEVERITIES)}
    for finding in sorted(view["findings"], key=lambda f: (order[f["severity"]], f["id"])):
        where = printable(names.get(finding["file"], finding["file"][:12]), 40)
        yield f"  F-{finding['id']:<5} {finding['severity']:6}  {claim(finding)}  ({where})"


def tree(view: dict[str, Any]) -> Iterator[str]:
    """Every file under the one it came from. A file that turns up again is not opened again."""
    known = {file["sha256"]: file for file in view["files"]}
    children: dict[str | None, list[tuple[str, dict[str, Any]]]] = {}
    for file in view["files"]:
        for place in file["found"]:
            children.setdefault(place["parent"], []).append((file["sha256"], place))
    opened: set[str] = set()

    # A list of open branches instead of recursion, because a hostile case can be deep.
    waiting = [(sha256, place, "", "") for sha256, place in reversed(children.get(None, []))]
    while waiting:
        sha256, place, first, rest = waiting.pop()
        file = known[sha256]
        how = f" {place['how']}" if place["how"] not in (None, "extracted") else ""
        again = "  (shown above)" if sha256 in opened and children.get(sha256) else ""
        yield (
            f"{first}{printable(place['name'], 80)}  {file['type'] or 'not identified'}  "
            f"{size(file['size'])}  {sha256[:12]}{how}{again}"
        )
        if sha256 in opened:
            continue
        opened.add(sha256)
        below = children.get(sha256, [])
        for number, (child, where) in reversed(list(enumerate(below))):
            last = number == len(below) - 1
            waiting.append(
                (child, where, rest + ("└─ " if last else "├─ "), rest + ("   " if last else "│  "))
            )


def indicators(view: dict[str, Any], *, raw: bool) -> Iterator[str]:
    for item in view["indicators"]:
        value = item["value"] if raw else defanged(item["kind"], item["value"])
        yield f"{item['kind']:12}  {printable(value, 500)}"
    for file in view["files"]:
        yield f"{'sha256':12}  {file['sha256']}"


SHARED = {
    "import-hash": "same import hash",
    "debug-path": "built as",
    "module-id": "same .NET build",
    "signer": "signed by",
    "mutex": "made the mutex",
    "service": "installed the service",
}


def comparison(relations: list[dict[str, Any]], view: dict[str, Any]) -> Iterator[str]:
    """Other cases with something in common. ``view`` gives the names of this case's files."""
    names = {file["sha256"]: file["found"][0]["name"] for file in view["files"]}
    if not relations:
        yield "No other case has anything in common with this one."
    for number, relation in enumerate(relations):
        if number:
            yield ""
        result = report.headline(relation["to_check"])
        yield (
            f"Case {case_name(relation['case'])}   {printable(relation['title'], 60)}   "
            f"{result}   {relation['strength']} link"
        )
        for item in relation["links"][:LINKS]:
            yield f"  {item['strength']:8}  {link(item, names)}"
        if (more := len(relation["links"]) - LINKS) > 0:
            yield f"  and {more} more, see --json"


def link(item: dict[str, Any], names: dict[str, str]) -> str:
    """One thing in common, in words."""
    kind, value = item["kind"], item["value"]
    here = printable(names.get(item["file"], item["file"][:12]), 40)
    there = item["other_file"][:12]
    if kind == "same-file":
        return f"{here}: the same file"
    if kind == "similar-file":
        return f"{here}: nearly the same as {there} (TLSH distance {value})"
    if kind == "capability":
        return f"{here}: can do the same as {there} ({value} abilities)"
    if kind in SHARED:
        return f"{here}: {SHARED[kind]} {printable(value, 100)}, like {there}"
    return f"{kind} {printable(defanged(kind, value), 150)}"


def found(rows: list[dict[str, Any]], *, more: bool) -> Iterator[str]:
    """What a search found, by case."""
    if not rows:
        yield "Nothing found."
    case = None
    for row in rows:
        if row["case"] != case:
            if case is not None:
                yield ""
            case = row["case"]
            yield f"Case {case_name(case)}"
        value = printable(defanged(row["kind"], row["value"]), 120)
        yield f"  {row['kind']:12}  {value}  {row['file'][:12]}".rstrip()
    if more:
        yield ""
        yield "There is more. Search for a longer text to see fewer."


def finding(
    item: dict[str, Any], name: str, pieces: Iterable[tuple[str, int, bytes]]
) -> Iterator[str]:
    """``pieces`` are the evidence: what to call each, where it starts, and its bytes if any."""
    yield f"F-{item['id']}   {printable(item['claim'], 500)}"
    yield ""
    yield f"severity    {item['severity']}"
    yield f"confidence  {item['confidence']}"
    if item["attack"]:
        yield f"ATT&CK      {', '.join(item['attack'])}"
    yield f"found by    {item['plugin']}"
    yield f"in          {printable(name, 80)}  {item['file'][:12]}"
    for where, start, data in pieces:
        yield ""
        yield f"EVIDENCE  {where}"
        yield from (f"  {row}" for row in report.hexadecimal(data, start))


def file(entry: dict[str, Any], view: dict[str, Any]) -> Iterator[str]:
    yield f"sha256  {entry['sha256']}"
    yield f"size    {size(entry['size'])}"
    yield f"type    {entry['type'] or 'not identified'}"
    for place in entry["found"]:
        origin = f"  {place['how']} from {place['parent'][:12]}" if place["parent"] else ""
        yield f"name    {printable(place['name'], 200)}{origin}"
    yield ""
    yield "CHECKS"
    runs = [run for run in view["runs"] if run["file"] == entry["sha256"]]
    for run in runs:
        note = f"  {printable(run['message'], 300)}" if run["message"] else ""
        yield f"  {run['plugin']:16} {run['outcome']:10} {run['seconds']:5.1f} s{note}"
    mine = [item for item in view["findings"] if item["file"] == entry["sha256"]]
    if mine:
        yield ""
        yield "FINDINGS"
        yield from findings({**view, "findings": mine})
    for run in runs:
        if run["facts"]:
            yield ""
            yield f"FACTS from {run['plugin']}"
            lines = json.dumps(run["facts"], indent=2, ensure_ascii=False).split("\n")
            yield from (f"  {printable(line, 200)}" for line in lines[:60])
            if len(lines) > 60:
                yield f"  and {len(lines) - 60} more lines, see --json"


def request(item: dict[str, Any], names: list[str]) -> Iterator[str]:
    """Everything to know before saying yes."""
    yield f"REQUEST {item['id']}   {item['action']}   {item['state']}"
    yield ""
    yield f"case        {case_name(item['case'])}"
    yield f"file        {item['file']}"
    if names:
        yield f"name        {printable(names[0], 80)}"
    for name, value in item["plan"].items():
        yield f"{printable(name, 20):11} {printable(value, 300)}"
    if item["plan"].get("network") == "live":
        yield ""
        yield "The sample will reach the internet. Its owner can notice that somebody runs it,"
        yield "and it can attack others from your line."
    yield ""
    yield from _steps(item)


def _steps(item: dict[str, Any]) -> Iterator[str]:
    for step in item["steps"]:
        at = step["at"][:16].replace("T", " ")
        yield f"{at} UTC  {step['step']:9} {printable(step['who'], 80)}"


def people(items: list[dict[str, Any]]) -> Iterator[str]:
    if not items:
        yield "Nobody has an account. To make one: deadduck team add NAME"
    for item in items:
        state = "" if item["ready"] else "  has not chosen a password yet"
        state = state if item["active"] else "  switched off"
        yield f"{item['name']:32} {item['role']:8} {item['cases']:>5} cases{state}"


def journal(items: list[dict[str, Any]]) -> Iterator[str]:
    if not items:
        yield "Nothing has happened yet."
    for item in items:
        case = f"case {case_name(item['case'])}: " if item["case"] else ""
        yield f"{item['at'][:19]}  {printable(item['who'], 60)}  {case}{printable(item['what'])}"


def approvals(items: list[dict[str, Any]]) -> Iterator[str]:
    if not items:
        yield "Nobody has asked to run a file."
    for number, item in enumerate(items):
        if number:
            yield ""
        plan = ", ".join(f"{name} {value}" for name, value in item["plan"].items())
        yield f"{item['id']:>4}  {item['state']:9} {item['action']} {item['file'][:12]}"
        yield f"      case {case_name(item['case'])}, {printable(plan, 300)}"
        yield from (f"      {line}" for line in _steps(item))
