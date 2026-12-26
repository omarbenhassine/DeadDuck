"""Undoes the tricks that make a script hard to read, without running any of it.

Each step replaces an expression by the text it would produce. Steps repeat until nothing changes,
because tricks are often stacked. A step that is unsure leaves the script as it is.
"""

import re
from collections import Counter
from collections.abc import Callable
from itertools import islice
from urllib.parse import unquote_to_bytes

LARGEST = 8 * 1024 * 1024
ROUNDS = 20

type Step = Callable[[str], str]

# A plain text in single or double quotes. Anything the language would work out is left alone.
ONE = r"'[^'\r\n]*'"
TWO = r'"[^"\r\n]*"'
TEXT = rf"(?:{ONE}|{TWO})"


def inner(literal: str) -> str:
    return literal[1:-1]


def quote(text: str, mark: str = "'") -> str | None:
    """``text`` as a literal, or None if it cannot be written as a simple one."""
    if any(letter in text for letter in "\r\n"):
        return None
    if mark not in text:
        return mark + text + mark
    other = "'" if mark == '"' else '"'
    return other + text + other if other not in text else None


def replace(pattern: str, make: Callable[[re.Match[str]], str | None], flags: int = re.I) -> Step:
    """A step that rewrites each match, or leaves it when ``make`` returns None."""
    compiled = re.compile(pattern, flags)

    def rewrite(match: re.Match[str]) -> str:
        made = make(match)
        return match.group() if made is None else made

    return lambda text: compiled.sub(rewrite, text)


def letters(numbers: str) -> str | None:
    """Text from character numbers, such as "72, 0x69"."""
    found = []
    for number in re.findall(r"0x[0-9a-f]+|&h[0-9a-f]+|\d+", numbers, re.I):
        value = int(number[2:], 16) if number[:2].lower() in ("0x", "&h") else int(number)
        if not 0 < value < 0xD800:
            return None
        found.append(chr(value))
    return "".join(found)


def joined(operator: str, mark: str = "'") -> Step:
    """'ab' + 'cd' becomes 'abcd'."""
    chain = rf"{TEXT}(?:\s*{operator}\s*{TEXT})+"

    def make(match: re.Match[str]) -> str | None:
        return quote("".join(inner(piece) for piece in re.findall(TEXT, match.group())), mark)

    return replace(chain, make)


def constants(name: str, assign: str) -> Step:
    """Put a variable's text where the variable is used, if it is set only once, to plain text."""
    assignment = re.compile(
        rf"(?:^|[;{{])\s*(?:{assign})?(?P<name>{name})\s*=\s*(?P<value>{TEXT})"
        rf"[^\S\r\n]*(?=[;}}\r\n]|\Z)|{TEXT}",
        re.I | re.M,
    )
    setting = re.compile(rf"(?<![\w$.])(?P<name>{name})\s*[+\-*&]?=(?!=)", re.I)

    def step(text: str) -> str:
        times = Counter(match["name"].lower() for match in setting.finditer(text))
        known = {
            match["name"].lower(): match["value"]
            for match in assignment.finditer(text)
            if match["name"] and times[match["name"].lower()] == 1
        }
        known = dict(islice(known.items(), 2000))
        if not known:
            return text
        # Only next to an operator or bracket, where a text can stand in for the variable.
        names = "|".join(sorted(map(re.escape, known), key=len, reverse=True))
        use = re.compile(
            rf"(?P<skip>{TEXT})|(?<![\w$.])(?P<name>{names})(?![\w(\[])(?!\s*[+\-*&]?=[^=])", re.I
        )
        size = len(text)

        def put(match: re.Match[str]) -> str:
            nonlocal size
            if match["skip"] is not None:
                return match.group()
            value = known[match["name"].lower()]
            size += len(value)
            return value if size < LARGEST else match.group()

        return use.sub(put, text)

    return step


POWERSHELL_NAMES = constants(r"\$[a-z_]\w*", r"")
JAVASCRIPT_NAMES = constants(r"[a-z_$][\w$]*", r"(?:var|let|const)\s+")
VBSCRIPT_NAMES = constants(r"[a-z]\w*", r"")


# PowerShell


def format_operator(match: re.Match[str]) -> str | None:
    """("{1}{0}" -f 'b','a') becomes 'ab'."""
    pieces = [inner(piece) for piece in re.findall(TEXT, match["values"])]
    try:
        made = re.sub(r"\{(\d+)\}", lambda m: pieces[int(m[1])], inner(match["format"]))
    except IndexError:
        return None
    return quote(made)


def literal_replace(match: re.Match[str]) -> str | None:
    old = inner(match["old"])
    return quote(inner(match["text"]).replace(old, inner(match["new"]))) if old else None


def regex_replace(match: re.Match[str]) -> str | None:
    old = inner(match["old"])
    if not old or re.search(r"[\\^$.|?*+()\[\]{}]", old):
        return None  # A real pattern, not plain text.
    new = inner(match["new"])
    if "$" in new:
        return None
    return quote(re.sub(re.escape(old), lambda _: new, inner(match["text"]), flags=re.I))


POWERSHELL: list[Step] = [
    # A backtick before an ordinary letter does nothing. Before these few it means something.
    replace(r"(?<=[\w$-])`(?=[^\W\d_abefnrtuv])|(?<=[\w$-])`(?=[A-Z])", lambda _: "", 0),
    replace(
        r"\[char\[\]\]\s*\(\s*(?P<numbers>[\dxa-f,\s]+)\)\s*-join\s*(?:''|\"\")",
        lambda m: (made := letters(m["numbers"])) and quote(made),
    ),
    replace(
        r"-join\s*(?P<open>\()?\s*\[char\[\]\]\s*\(\s*(?P<numbers>[\dxa-f,\s]+)\)(?(open)\s*\))",
        lambda m: (made := letters(m["numbers"])) and quote(made),
    ),
    replace(
        r"\[string\]\s*\[char\]\s*(?P<n>0x[0-9a-f]+|\d+)|\[char\]\s*\(?(?P<m>0x[0-9a-f]+|\d+)\)?",
        lambda m: (made := letters(m["n"] or m["m"])) and quote(made),
    ),
    replace(
        rf"\(\s*(?P<format>{TEXT})\s*-f\s*(?P<values>{TEXT}(?:\s*,\s*{TEXT})*)\s*\)",
        format_operator,
    ),
    replace(rf"(?P<format>{TEXT})\s*-f\s*(?P<values>{TEXT}(?:\s*,\s*{TEXT})*)", format_operator),
    replace(
        rf"\(?(?P<text>{TEXT})\)?\s*\.\s*['\"]?replace['\"]?(?:\.invoke)?\s*"
        rf"\(\s*(?P<old>{TEXT})\s*,\s*(?P<new>{TEXT})\s*\)",
        literal_replace,
    ),
    replace(
        rf"\(?(?P<text>{TEXT})\)?\s*-[ci]?replace\s*\(?(?P<old>{TEXT})\)?\s*,\s*\(?(?P<new>{TEXT})\)?",
        regex_replace,
    ),
    replace(
        rf"-join\s*(?P<open>\()?\s*(?P<text>{TEXT})\s*\[\s*-1\s*\.\.\s*-(?P<n>\d+)\s*\]"
        rf"(?(open)\s*\))"
        rf"|(?P<text2>{TEXT})\s*\[\s*-1\s*\.\.\s*-(?P<n2>\d+)\s*\]\s*-join\s*(?:''|\"\")",
        lambda m: quote(inner(m["text"] or m["text2"])[::-1][: int(m["n"] or m["n2"])]),
    ),
    joined(r"\+"),
    replace(rf"(?<![\w\]])\(\s*(?P<text>{TEXT})\s*\)(?!\s*[\[.])", lambda m: m["text"]),
    POWERSHELL_NAMES,
]


# JavaScript


def js_escape(match: re.Match[str]) -> str | None:
    # Escapes for letters outside plain English are ordinary, so only the others are a trick.
    letter = chr(int(match["code"] or match["wide"], 16))
    return letter if " " <= letter <= "~" and letter not in "'\"\\`" else None


def js_unescape(match: re.Match[str]) -> str | None:
    text = re.sub(
        r"%u([0-9a-f]{4})", lambda m: chr(int(m[1], 16)), inner(match["text"]), flags=re.I
    )
    if any("\ud800" <= letter <= "\udfff" for letter in text):
        return None
    return quote(unquote_to_bytes(text).decode("utf-8", errors="replace"))


JAVASCRIPT: list[Step] = [
    replace(r"\\(?:x(?P<code>[0-9a-f]{2})|u(?P<wide>[0-9a-f]{4}))", js_escape),
    replace(
        r"String\s*(?:\.\s*fromCharCode|\[\s*['\"]fromCharCode['\"]\s*\])\s*"
        r"\((?P<numbers>[\dxa-f,\s]+)\)",
        lambda m: (made := letters(m["numbers"])) and quote(made),
    ),
    replace(
        rf"\b(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*(?P<text>{TEXT})\s*\)", js_unescape
    ),
    replace(
        rf"(?P<text>{TEXT})\s*\.split\(\s*(?:''|\"\")\s*\)\s*\.reverse\(\s*\)"
        rf"\s*\.join\(\s*(?:''|\"\")\s*\)",
        lambda m: quote(inner(m["text"])[::-1]),
    ),
    replace(
        rf"(?P<text>{TEXT})\s*\.split\(\s*(?P<old>{TEXT})\s*\)\s*\.join\(\s*(?P<new>{TEXT})\s*\)",
        literal_replace,
    ),
    joined(r"\+"),
    replace(rf"(?<![\w\])$])\(\s*(?P<text>{TEXT})\s*\)(?!\s*[\[.])", lambda m: m["text"]),
    JAVASCRIPT_NAMES,
]


# VBScript


VBSCRIPT: list[Step] = [
    replace(
        r"\bchrw?\s*\(\s*(?P<n>&h[0-9a-f]+|\d+)\s*\)",
        lambda m: (made := letters(m["n"])) and quote(made, '"'),
    ),
    replace(
        rf"\bstrreverse\s*\(\s*(?P<text>{TWO})\s*\)", lambda m: quote(inner(m["text"])[::-1], '"')
    ),
    replace(
        rf"\breplace\s*\(\s*(?P<text>{TWO})\s*,\s*(?P<old>{TWO})\s*,\s*(?P<new>{TWO})\s*\)",
        lambda m: (
            quote(inner(m["text"]).replace(inner(m["old"]), inner(m["new"])), '"')
            if inner(m["old"])
            else None
        ),
    ),
    replace(
        rf"{TWO}(?:\s*[&+]\s*{TWO})+",
        lambda m: quote("".join(inner(piece) for piece in re.findall(TWO, m.group())), '"'),
    ),
    VBSCRIPT_NAMES,
]


# Batch


def batch(text: str) -> str:
    """Take out ``^`` and put in the values of variables, in the order the lines run."""
    return set_values(re.sub(r"\^\r?\n", "", text), BATCH_VARIABLE, carets=True)


BATCH_VARIABLE = re.compile(
    r"[%!](?P<name>[^%!:=\r\n]+)"
    r"(?::~(?P<start>-?\d+)(?:,(?P<length>-?\d+))?|:(?P<old>[^=%!\r\n]+)=(?P<new>[^%!\r\n]*))?[%!]"
)
# A whole variable that stands by itself, so no word is put together from parts. The groups after
# its name never match, because taking a piece of a value is a trick.
BATCH_NAME = re.compile(
    r"(?<![\w%!^])[%!](?P<name>[^%!:=\r\n]+)(?P<start>(?!))?(?P<length>(?!))?(?P<old>(?!))?[%!]"
    r"(?![\w%!^])"
)


def set_values(text: str, variable: re.Pattern[str], *, carets: bool) -> str:
    """Put in the values of variables line by line, and take out ``^`` too if ``carets`` is set."""
    variables: dict[str, str] = {}
    size = 0
    lines = []

    def value(match: re.Match[str]) -> str:
        nonlocal size
        found = variables.get(match["name"].lower())
        if found is None:
            return match.group()
        if match["start"] is not None:
            start = int(match["start"])
            found = found[start:] if start >= 0 else found[max(len(found) + start, 0) :]
            if match["length"] is not None:
                length = int(match["length"])
                found = found[:length] if length >= 0 else found[: max(len(found) + length, 0)]
        elif match["old"] is not None:
            found = re.sub(re.escape(match["old"]), lambda _: match["new"], found, flags=re.I)
        size += len(found)
        return found if size < LARGEST else match.group()

    for line in text.splitlines(keepends=True):
        parts = line.split('"')
        if carets:  # Inside quotes ^ is an ordinary letter.
            parts[::2] = [re.sub(r"\^(.)", r"\1", part) for part in parts[::2]]
        made = variable.sub(value, '"'.join(parts))
        for command in re.split(r"&&?", made):
            if found := re.match(
                r"\s*@?set\s+\"([^=\"]+)=([^\"\r\n]*)\"", command, re.I
            ) or re.match(r"\s*@?set\s+(?!/)([^=\"\r\n]+)=([^\r\n]*)", command, re.I):
                name = found[1].strip().lower()
                variables[name] = found[2]
                # A value made of its own unknown old one would grow each time it is put in.
                if re.search(rf"[%!]{re.escape(name)}[%!:]", found[2], re.I):
                    del variables[name]
        lines.append(made)
    return "".join(lines)


# Shell


SHELL: list[Step] = [
    # Two quotes with nothing between them, and a backslash before an ordinary letter, do nothing.
    replace(r"(?<=[A-Za-z0-9_/.-])(?:''|\"\")(?=[A-Za-z0-9_/.-])", lambda _: "", 0),
    replace(r"(?<=[a-z])\\(?=[a-z])", lambda _: "", 0),
    replace(r"\$\{IFS\}|\$IFS(?:\$\d)?(?=\W|$)", lambda _: " ", 0),
    replace(
        r"\$'(?P<text>(?:\\x[0-9a-f]{2}|[^'\\\r\n])+)'",
        lambda m: quote(re.sub(r"\\x(..)", lambda c: chr(int(c[1], 16)), m["text"])),
    ),
]


# Python


def python_text(match: re.Match[str]) -> str | None:
    made = letters(match["numbers"])
    return quote(made) if made else None


PYTHON: list[Step] = [
    replace(r"\\(?:x(?P<code>[0-9a-f]{2})|u(?P<wide>[0-9a-f]{4}))", js_escape),
    replace(r"\bchr\s*\(\s*(?P<numbers>0x[0-9a-f]+|\d+)\s*\)", python_text),
    replace(rf"(?P<text>{TEXT})\s*\[\s*::\s*-1\s*\]", lambda m: quote(inner(m["text"])[::-1])),
    replace(
        rf"(?P<text>{TEXT})\s*\.\s*replace\s*\(\s*(?P<old>{TEXT})\s*,\s*(?P<new>{TEXT})\s*\)",
        literal_replace,
    ),
    replace(
        rf"(?:''|\"\")\s*\.\s*join\s*\(\s*\[(?P<texts>\s*{TEXT}(?:\s*,\s*{TEXT})*)\s*,?\s*\]\s*\)",
        lambda m: quote("".join(inner(text) for text in re.findall(TEXT, m["texts"]))),
    ),
    joined(r"\+"),
    replace(
        r"\b(?:getattr)\s*\(\s*(?P<of>[\w.]+)\s*,\s*['\"](?P<name>\w+)['\"]\s*\)",
        lambda m: f"{m['of']}.{m['name']}",
    ),
    replace(r"\b__import__\s*\(\s*['\"](?P<name>[\w.]+)['\"]\s*\)", lambda m: m["name"]),
]


STEPS: dict[str, list[Step]] = {
    "script/powershell": POWERSHELL,
    "script/javascript": JAVASCRIPT,
    "script/vbscript": VBSCRIPT,
    "script/batch": [batch],
    "script/shell": SHELL,
    "script/python": PYTHON,
}


NAMES: dict[str, Step] = {
    "script/powershell": POWERSHELL_NAMES,
    "script/javascript": JAVASCRIPT_NAMES,
    "script/vbscript": VBSCRIPT_NAMES,
    "script/batch": lambda text: set_values(text, BATCH_NAME, carets=False),
}


def use_names(text: str, kind: str) -> str:
    """Only put the text of a variable where the variable is used, and undo no trick."""
    return NAMES[kind](text) if kind in NAMES else text


def simplify(text: str, kind: str) -> str:
    # Batch files run line by line, so one pass is exact, and more would only repeat growth.
    for _ in range(1 if kind == "script/batch" else ROUNDS):
        before = text
        for step in STEPS.get(kind, []):
            text = step(text)
        if text == before:
            break
    return text
