"""What scripts for macOS do: AppleScript, and shell scripts that use macOS's own commands."""

import re

from deadduck.plugins.script.behaviour import rule

COMPILED = b"FasdUAS"

MACOS = [
    rule(
        "Shows a window that asks for the user's password",
        "high",
        "medium",
        ("T1056.002",),
        r"\bdisplay\s+dialog\b[\s\S]{0,600}\bhidden\s+answer\b",
        r"(?i)\b(?:password|passwort|contraseña|mot de passe|пароль)",
    ),
    rule(
        "Checks whether a password is right, as password thieves do",
        "high",
        "medium",
        ("T1056.002",),
        r"\bdscl\b[^\r\n]{0,60}\bauthonly\b",
    ),
    rule(
        "Reads the user's keychain",
        "medium",
        "medium",
        ("T1555.001",),
        r"\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|unlock-keychain)\b"
        r"|\blogin\.keychain(?:-db)?\b",
    ),
    rule(
        "Names files where browsers and wallets keep passwords and money",
        "high",
        "medium",
        ("T1555.003",),
        r"Application Support/|\.electrum/wallets",
        r"\bLogin Data\b|\blogins\.json\b|\bkey4\.db\b",
        r"\bCookies\b|\bWeb Data\b|\bcookies\.sqlite\b|\bwallets?\b",
    ),
    rule(
        "Removes the mark that makes macOS check a downloaded file",
        "medium",
        "medium",
        ("T1553.001",),
        r"\bxattr\b[^\r\n;|&]{0,80}com\.apple\.quarantine|\bxattr\s+-\w*c\w*\s",
    ),
    rule(
        "Turns off the protection of macOS",
        "high",
        "medium",
        ("T1562.001",),
        r"\bspctl\s+--(?:master|global)-disable\b|\bcsrutil\s+disable\b",
    ),
    rule(
        "Sets itself to run again by itself, through macOS",
        "low",
        "medium",
        ("T1543.001",),
        r"\blaunchctl\s+(?:load|bootstrap|submit)\b|(?:>|\bcp\b|\bmv\b|\btee\b)[^\r\n;|]{0,200}"
        r"/Library/Launch(?:Agents|Daemons)/|\bmake\s+(?:new\s+)?login\s+item\b",
    ),
    rule(
        "Hides what it does from the user",
        "medium",
        "medium",
        ("T1564.003",),
        r"\bkillall\s+(?:-\w+\s+)*[\"']?Terminal\b"
        r"|\btell\s+application\s+\\?\"Terminal\\?\"[\s\S]{0,100}\bvisible\b[\s\S]{0,40}\bfalse\b",
    ),
]
APPLESCRIPT = [
    *MACOS,
    rule(
        "Runs commands in a shell",
        "low",
        "medium",
        ("T1059.002", "T1059.004"),
        r"\bdo\s+shell\s+script\b",
    ),
    rule(
        "Runs commands as administrator",
        "low",
        "medium",
        ("T1548.004",),
        r"\bwith\s+administrator\s+privileges\b",
    ),
    rule(
        "Copies files to another place, as programs that steal do",
        "low",
        "low",
        ("T1005",),
        r"\bduplicate\s+(?:file|every\s+file|files)\b",
    ),
]


def texts(data: bytes) -> str:
    """The texts in a compiled script, one on each line."""
    wide = re.compile(rb"(?:\x00[\x09\x0a\x0d\x20-\x7e]){3,}")
    narrow = re.compile(rb"[\x09\x20-\x7e]{4,}")
    found = [(m.start(), m.group().decode("utf-16-be")) for m in wide.finditer(data)]
    found += [(m.start(), m.group().decode("ascii")) for m in narrow.finditer(data)]
    return "\n".join(text for _, text in sorted(found))
