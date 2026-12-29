"""Writes a case as one HTML page that opens without a network and shows samples only as text.

Three layers keep a hostile sample out of the reader's browser. Every value passes ``text``, which
spells out control characters and escapes HTML. The page has no scripts, links or image files, only
drawings of our own. And its own security policy tells the browser to refuse anything but the one
style sheet below.
"""

import base64
import hashlib
from collections.abc import Callable, Iterable, Iterator, Sequence
from html import escape
from pathlib import Path
from typing import Any

from deadduck.core.excerpt import AROUND, Excerpt, excerpt
from deadduck.core.model import Notes
from deadduck.core.text import URL, defanged, event_target, printable

type Reader = Callable[[str, int, int], bytes]
"""Part of a sample, given its hash, a position and a length."""

WORDMARK = Path(__file__).with_name("wordmark.svg").read_text("utf-8").strip()
SIGNS = {  # The same as in the GUI.
    "some": "M10 2 18.500 17.500H1.500ZM10 7.500v4.500M10 14v1.800",
    "nothing": "M7.700 8a2.300 2.300 0 1 1 3.300 2.200c-.7.300-1 .7-1 1.400M10 13.200v1.700",
}
SEVERITIES = ("high", "medium", "low", "info")
MAX_ROWS = 1000
MAX_DEPTH = 12  # levels to indent
MAX_EVENTS = 300  # of one record
EXCERPT = 96  # bytes of evidence for each reason
LONGEST = 600  # and how many if they are text

STYLE = """
:root { color-scheme: light; --ink: #17181b; --soft: #5a5964; --line: #d3d2da; --page: #ffffff;
  --panel: #f0f0f4; --high: #b3261e; --medium: #735400; --nothing: #5c4896;
  --on-tone: #ffffff; }
@media screen and (prefers-color-scheme: dark) { :root { color-scheme: dark; --ink: #f3ebe4;
  --soft: #aeabb8; --line: #343740; --page: #111215; --panel: #1a1b1f; --high: #ff6f61;
  --medium: #ffdc52; --nothing: #c9b8f2; --on-tone: #17181b; } }
* { box-sizing: border-box; }
body { margin: 0 auto; padding: 2.5rem 1.5rem 4rem; max-width: 62rem; background: var(--page);
  color: var(--ink); font: 1rem/1.55 "Segoe UI", system-ui, sans-serif; }
header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: .5rem 1rem; margin-bottom: 1.5rem; padding-bottom: 1rem; border-bottom: 3px solid; }
.wordmark { display: block; width: 10.75rem; }
h1 { font-size: 1.75rem; line-height: 1.2; margin: 0; overflow-wrap: anywhere; }
h2 { font-size: 1.25rem; line-height: 1.3; margin: 2.5rem 0 .75rem; }
h3 { font-size: 1rem; margin: 1.5rem 0 .5rem; overflow-wrap: anywhere; }
p { margin: .35rem 0; max-width: 44rem; overflow-wrap: anywhere; }
.soft { color: var(--soft); font-size: .9rem; }
.headline { display: flex; align-items: center; gap: 1.4rem; margin: 1.25rem 0 0;
  padding: 1.35rem 1.6rem; background: var(--tone); color: var(--on-tone);
  print-color-adjust: exact; -webkit-print-color-adjust: exact; }
.headline svg { flex: none; height: 2.4rem; }
.headline strong { display: block; font-size: 2rem; line-height: 1.15; font-style: italic; }
.some { --tone: var(--medium); } .nothing { --tone: var(--nothing); }
ol, ul { padding-left: 1.3rem; } li { margin: .45rem 0; overflow-wrap: anywhere; }
code, pre { font: .8rem/1.6 ui-monospace, "Cascadia Mono", Consolas, monospace; }
code { overflow-wrap: anywhere; }
pre { margin: .5rem 0 1.25rem; padding: .75rem .9rem; overflow-x: auto; background: var(--panel); }
pre.text { white-space: pre-wrap; overflow-wrap: anywhere; margin-bottom: .35rem; }
pre + .soft { margin-bottom: 1.25rem; }
mark { background: none; color: inherit; font-weight: 700; text-decoration: underline; }
.wide { overflow-x: auto; } .wide + .wide { margin-top: 1.5rem; }
table { width: 100%; min-width: 46rem; border-collapse: collapse; font-size: .85rem; }
th, td { padding: .45rem .9rem .45rem 0; text-align: left; vertical-align: top;
  border-bottom: 1px solid var(--line); }
th { white-space: nowrap; border-bottom: 2px solid var(--ink); }
td { overflow-wrap: break-word; } td.short { white-space: nowrap; }
.high { color: var(--high); font-weight: 600; } .medium { color: var(--medium); }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--line); }
@media print { body { max-width: none; padding: 0; } h2, h3 { break-after: avoid; }
  tr, li, pre, .headline, .reason { break-inside: avoid; } pre { white-space: pre-wrap; }
  .wide { overflow: visible; } table { min-width: 0; font-size: .72rem; }
  td { overflow-wrap: anywhere; min-width: 5.5rem; } tr:first-child { break-after: avoid; }
  td.short { overflow-wrap: break-word; white-space: normal; min-width: 0; } }
"""
_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
POLICY = f"default-src 'none'; style-src 'sha256-{_HASH}'; base-uri 'none'; form-action 'none'"


def text(value: object, longest: int = 300) -> str:
    """Any value as harmless HTML text."""
    return escape(printable(str(value), longest))


def headline(to_check: int | None) -> str:
    """How many findings deserve a look. That is a fact about the case, and not a verdict."""
    if to_check is None:
        return "Not finished"
    if not to_check:
        return "Nothing stands out"
    return f"{to_check} {'finding' if to_check == 1 else 'findings'} to check"


def meaning(summary: dict[str, Any]) -> str:
    if summary["to_check"]:
        return "Look at the evidence below and decide."
    if summary["not_checked"]:
        return "But not everything was checked, see below."
    return "Every check that applies ran to the end. Malware can still pass them all."


def chosen(view: dict[str, Any], notes: Notes) -> dict[str, Any]:
    """The overview as the analyst wants to report it. It says how much was left out."""
    out = set(notes.left_out)
    findings = [item for item in view["findings"] if item["id"] not in out]
    listed = {
        side: [number for number in view["summary"][side] if number not in out]
        for side in ("to_check", "reassuring")
    }
    return {
        **view,
        "notes": notes.text,
        "left_out": len(view["findings"]) - len(findings),
        "summary": {**view["summary"], **listed},
        "findings": findings,
        "suggestions": [item for item in view["suggestions"] if item["state"] == "accepted"],
    }


def html(view: dict[str, Any], read: Reader) -> str:
    """The page for a case, given its overview."""
    return "\n".join(_page(view, read)) + "\n"


def _page(view: dict[str, Any], read: Reader) -> Iterator[str]:
    case, summary = view["case"], view["summary"]
    title = f"Case {case['id']:04}: {text(case['title'])}"
    sign = "some" if summary["to_check"] else "nothing"
    count = len(view["files"])
    yield "<!doctype html>"
    yield '<html lang="en">'
    yield "<head>"
    yield '<meta charset="utf-8">'
    yield f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">'
    yield '<meta name="referrer" content="no-referrer">'
    yield '<meta name="viewport" content="width=device-width, initial-scale=1">'
    yield f"<title>{title}</title>"
    yield f"<style>{STYLE}</style>"
    yield "</head>"
    yield "<body>"
    yield f'<header>{WORDMARK}<span class="soft">Malware analysis report</span></header>'
    yield f"<h1>{title}</h1>"
    yield (
        f'<p class="soft">Opened {_date(case["created"])}, '
        f"{count} {'file' if count == 1 else 'files'}</p>"
    )
    yield (
        f'<div class="headline {sign}">{_sign(sign)}'
        f"<div><strong>{headline(len(summary['to_check']))}</strong>{meaning(summary)}</div></div>"
    )
    if view["practice"]:
        yield f"<p><strong>{text(view['practice'])}</strong></p>"
    yield f"<p><strong>{text(view['no_verdict'])}</strong></p>"
    if view["experimental"]:
        kinds = text(", ".join(view["experimental"]))
        yield f"<p>Experimental, hardly tried so far: {kinds}.</p>"
    if view.get("notes"):
        yield "<h2>Notes of the analyst</h2>"
        yield from (f"<p>{text(line, 5000)}</p>" for line in view["notes"].splitlines() if line)
    yield from _reasons(view, read)
    if view.get("left_out"):
        count = view["left_out"]
        yield (
            f"<p>The analyst left {count} {'finding' if count == 1 else 'findings'} "
            "out of this report.</p>"
        )
    yield "<h2>What was not checked</h2>"
    if summary["not_checked"]:
        yield from _list("ul", (text(line, 400) for line in summary["not_checked"]))
    else:
        yield "<p>Every check that applies to these files ran to the end.</p>"
    yield from _suggestions(view)
    yield from _behaviour(view)
    yield from _files(view)
    yield from _findings(view)
    yield from _indicators(view)
    yield from _checks(view)
    yield (
        f'<footer class="soft"><p>DeadDuck {text(view["deadduck"])}. Addresses are written so '
        "that they cannot be opened by accident. Text from samples is shown with unusual "
        "characters spelled out.</p></footer>"
    )
    yield "</body>"
    yield "</html>"


def _sign(name: str) -> str:
    return (
        '<svg aria-hidden="true" viewBox="0 0 20 20" fill="none" '
        f'stroke="currentColor" stroke-width="2"><path d="{SIGNS[name]}"/></svg>'
    )


def _suggestions(view: dict[str, Any]) -> Iterator[str]:
    """Only what the analyst accepted, and never without saying where it came from."""
    accepted = [item for item in view["suggestions"] if item["state"] == "accepted"]
    if accepted:
        yield "<h2>Suggested by an AI, and accepted by the analyst</h2>"
        yield "<p>DeadDuck did not check these claims.</p>"
        yield from _list(
            "ul",
            (
                f"{text(item['claim'], 600)} "
                f'<span class="soft">Rests on {text(", ".join(item["cites"]))}.</span>'
                for item in accepted
            ),
        )


def _date(moment: str) -> str:
    return text(f"{moment[:10]} {moment[11:16]} UTC")


def _list(kind: str, items: Iterable[str]) -> Iterator[str]:
    yield f"<{kind}>"
    yield from (f"<li>{item}</li>" for item in items)
    yield f"</{kind}>"


def _table(heads: Sequence[str], rows: Sequence[Sequence[str]], left_out: int = 0) -> Iterator[str]:
    """Rows of finished HTML. A cell that begins with a tab is short and stays on one line."""
    yield '<div class="wide"><table>'
    yield "<tr>" + "".join(f"<th>{head}</th>" for head in heads) + "</tr>"
    for row in rows:
        cells = (
            f'<td class="short">{cell[1:]}</td>' if cell[:1] == "\t" else f"<td>{cell}</td>"
            for cell in row
        )
        yield "<tr>" + "".join(cells) + "</tr>"
    yield "</table></div>"
    if left_out:
        yield f'<p class="soft">{left_out:,} more are left out here. The JSON report has all.</p>'


def _names(view: dict[str, Any]) -> dict[str, str]:
    return {file["sha256"]: file["found"][0]["name"] for file in view["files"]}


def _reasons(view: dict[str, Any], read: Reader) -> Iterator[str]:
    known = {finding["id"]: finding for finding in view["findings"]}
    names = _names(view)
    summary = view["summary"]
    yield "<h2>Findings to check</h2>"
    if not summary["to_check"] and not view.get("left_out"):
        yield "<p>No finding stands out.</p>"
    events = {
        (run["file"], run["plugin"], event["number"]): event
        for run in view["behaviour"]
        for event in run["events"]
    }
    for number in summary["to_check"]:
        finding = known[number]
        yield (
            f'<div class="reason"><p><strong>{text(finding["claim"], 500)}</strong><br>'
            f'<span class="soft">F-{number} in {text(names[finding["file"]], 100)}, severity '
            f"{finding['severity']}, confidence {finding['confidence']}</span></p>"
        )
        piece = finding["evidence"][0]
        if piece["kind"] == "offset":
            yield from _bytes(finding["file"], piece["start"], piece["length"], read)
        elif piece["kind"] == "event":
            event = events[finding["file"], finding["plugin"], piece["start"]]
            yield f"<pre>{escape(event_line(event))}</pre>"
        else:
            yield f"<pre>{text(piece['kind'])} {piece['start']:#x}</pre>"
        yield "</div>"
    if summary["reassuring"]:
        yield "<h2>What looks ordinary</h2>"
        yield "<p>This proves nothing, because malware can carry stolen signatures.</p>"
        yield from _list(
            "ul",
            (f"{text(known[n]['claim'], 500)} (F-{n})" for n in summary["reassuring"]),
        )


def _bytes(file: str, start: int, length: int, read: Reader) -> Iterator[str]:
    """Evidence as text, with the line around it, or as bytes if it is no text."""
    first = max(start - AROUND, 0)
    length = max(length, 1)
    shown = min(length, LONGEST)
    data = read(file, first, start - first + shown + (AROUND if shown == length else 0))
    if found := excerpt(data, start - first, shown):
        more = "…" if shown < length else ""
        before, marked, after = map(_several, _unclickable(found))
        yield f'<pre class="text">{before}<mark>{marked}</mark>{more}{after}</pre>'
        yield f'<p class="soft">The evidence is marked. It is at byte {start:#x} of the file.</p>'
    else:
        shown_bytes = data[start - first :][: min(length, EXCERPT)]
        yield f"<pre>{escape(chr(10).join(hexadecimal(shown_bytes, start)))}</pre>"


def _unclickable(found: Excerpt) -> Iterator[str]:
    """The three parts, with every address in them defanged, also one that lies across them."""
    parts = (found.before, found.marked, found.after)
    whole = "".join(parts)
    letters = list(whole)
    for match in URL.finditer(whole):
        host = match[0].index("://")
        for at in range(match.start(), match.end()):
            if at - match.start() > host and letters[at] == ".":
                letters[at] = "[.]"
        if match[0][:4].lower() == "http":
            letters[match.start() + 1 : match.start() + 3] = "xx"
    start = 0
    for part in parts:
        yield "".join(letters[start : start + len(part)])
        start += len(part)


def _several(some: str) -> str:
    """Lines of a sample as harmless HTML text."""
    return "\n".join(text(line, 2 * LONGEST) for line in some.expandtabs(4).split("\n"))


def event_line(event: dict[str, Any]) -> str:
    """What a sample did, on one line."""
    when = "" if event["time"] is None else f" at {event['time'] / 1000:.1f} s"
    action = f"{event['kind']} {event['action']}"
    target = printable(event_target(event["kind"], event["target"]), 1000)
    return f"event {event['number']}{when}: {action} {target}"


def _behaviour(view: dict[str, Any]) -> Iterator[str]:
    if not view["behaviour"] and not view["detonations"]:
        return
    names = _names(view)
    yield "<h2>What it did when it ran</h2>"
    for run in view["detonations"]:
        plan, state = run["plan"], run["state"]
        yield (
            f"<p>{text(names[run['file']], 100)} ran in a sandbox for {text(plan['seconds'])} "
            f"seconds, with the network {text(plan['network'])}: {text(state)}.</p>"
        )
        if run["other_networks"]:
            networks = text(", ".join(run["other_networks"]))
            yield f"<p><strong>The report names a network that nobody approved: {networks}"
            yield "</strong></p>"
    yield "<p>A program can notice a sandbox and do less there than on a real computer.</p>"
    for record in view["behaviour"]:
        yield from _record(record, names[record["file"]])


def _record(record: dict[str, Any], name: str) -> Iterator[str]:
    """The processes of one record, and what they did apart from writing files."""
    yield f"<h3>{text(name, 100)}, read by {text(record['plugin'])}</h3>"
    events = record["events"]
    starts = {
        event["process"]: event
        for event in reversed(events)
        if event["kind"] == "process" and event["action"] == "start"
    }
    depths: dict[int, int] = {}
    children: dict[int | None, list[int]] = {}
    for number in sorted(starts):
        parent = starts[number]["parent"]
        children.setdefault(parent if parent in starts else None, []).append(number)
    # A list of what is left instead of recursion, because a hostile report can be deep. Processes
    # that started each other in a circle hang on nothing, so they come last.
    waiting = [(n, 0) for n in [*sorted(starts, reverse=True), *reversed(children.get(None, []))]]
    while waiting:
        number, depth = waiting.pop()
        if number not in depths:
            depths[number] = depth
            waiting += [(child, depth + 1) for child in reversed(children.get(number, []))]
    rows = [
        (
            "&emsp;" * min(depth, MAX_DEPTH) + text(_process(starts[number]), 100),
            "\t" + _seconds(starts[number]),
            f"<code>{text(event_target('process', starts[number]['target']), 500)}</code>",
        )
        for number, depth in depths.items()
    ]
    if rows:
        heads = ("Process", "Started", "Command")
        yield from _table(heads, rows[:MAX_EVENTS], len(rows[MAX_EVENTS:]))
    # Files come last, because there are often hundreds of them.
    listed = {event["number"] for event in starts.values()}
    shown = [event for event in events if event["number"] not in listed]
    shown.sort(key=lambda event: event["kind"] == "file")
    kept = shown[:MAX_EVENTS]
    kept.sort(key=lambda event: (event["time"] is None, event["time"] or 0, event["number"]))
    acts = [
        (
            "\t" + _seconds(event),
            text(_process(starts[event["process"]]), 60) if event["process"] in starts else "",
            "\t" + text(f"{event['kind']} {event['action']}"),
            f"<code>{text(event_target(event['kind'], event['target']), 500)}</code>",
        )
        for event in kept
    ]
    if acts:
        titles = ("Time", "Process", "Action", "What")
        yield from _table(titles, acts, len(shown[MAX_EVENTS:]))


def _process(start: dict[str, Any]) -> str:
    return str(start["detail"].get("name") or start["target"])


def _seconds(event: dict[str, Any]) -> str:
    return "" if event["time"] is None else f"{event['time'] / 1000:.1f} s"


def hexadecimal(data: bytes, start: int) -> Iterator[str]:
    for at in range(0, len(data), 16):
        row = data[at : at + 16]
        letters = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in row)
        yield f"{start + at:08x}  {row.hex(' '):47}  {letters}"


def _files(view: dict[str, Any]) -> Iterator[str]:
    """Each file once, below the first file it was found in."""
    children: dict[str | None, list[dict[str, Any]]] = {}
    for file in view["files"]:
        children.setdefault(file["found"][0]["parent"], []).append(file)
    rows = []
    waiting = [(file, 0) for file in reversed(children.get(None, []))]
    while waiting:
        file, depth = waiting.pop()
        place = file["found"][0]
        how = f' <span class="soft">{place["how"]}</span>' if place["how"] else ""
        rows.append(
            (
                "&emsp;" * min(depth, MAX_DEPTH) + text(place["name"], 120) + how,
                "\t" + text(file["type"] or "not identified"),
                f"\t{file['size']:,}",
                f"<code>{file['sha256']}</code>",
            )
        )
        waiting += [(child, depth + 1) for child in reversed(children.get(file["sha256"], []))]
    yield "<h2>Files</h2>"
    heads = ("Name", "Type", "Bytes", "SHA-256")
    yield from _table(heads, rows[:MAX_ROWS], len(rows[MAX_ROWS:]))


def _findings(view: dict[str, Any]) -> Iterator[str]:
    names = _names(view)
    ordered = sorted(view["findings"], key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))
    yield "<h2>All findings</h2>"
    if not ordered:
        yield "<p>None.</p>"
        return
    rows = [
        (
            f"\tF-{item['id']}",
            f'\t<span class="{item["severity"]}">{item["severity"]}</span>',
            f"\t{item['confidence']}",
            text(item["claim"], 500),
            text(names[item["file"]], 80),
            "\t" + text(", ".join(item["attack"])),
        )
        for item in ordered[:MAX_ROWS]
    ]
    heads = ("Number", "Severity", "Confidence", "Finding", "File", "ATT&amp;CK")
    yield from _table(heads, rows, len(ordered[MAX_ROWS:]))


def _indicators(view: dict[str, Any]) -> Iterator[str]:
    found = view["indicators"]
    names = _names(view)
    yield "<h2>Addresses, paths and other traces</h2>"
    if not found:
        yield "<p>None.</p>"
        return
    yield "<p>Ordinary software contains such traces too. Check one before you block it.</p>"
    rows = [
        (
            "\t" + text(item["kind"]),
            f"<code>{text(defanged(item['kind'], item['value']), 500)}</code>",
            text(names[item["seen"][0]["file"]], 80),
            text(item["seen"][0]["context"], 200),
        )
        for item in found[:MAX_ROWS]
    ]
    yield from _table(("Kind", "Value", "File", "Where"), rows, len(found[MAX_ROWS:]))


def _checks(view: dict[str, Any]) -> Iterator[str]:
    names = _names(view)
    runs = view["runs"]
    yield "<h2>Checks that ran</h2>"
    rows = [
        (
            "\t" + text(run["plugin"]),
            "\t" + text(run["version"]),
            text(names[run["file"]], 80),
            "\t" + text(run["outcome"]),
            f"\t{run['seconds']:.1f} s",
            text(run["message"], 300),
        )
        for run in runs[:MAX_ROWS]
    ]
    heads = ("Plugin", "Version", "File", "Outcome", "Time", "Note")
    yield from _table(heads, rows, len(runs[MAX_ROWS:]))
