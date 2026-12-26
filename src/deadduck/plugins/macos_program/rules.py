"""What the functions and texts of a macOS program suggest."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    claim: str
    level: str
    attack: tuple[str, ...]
    needs: tuple[re.Pattern[str], ...]  # each must match something


def rule(claim: str, level: str, attack: str, *needs: str) -> Rule:
    return Rule(claim, level, tuple(attack.split()), tuple(re.compile(need) for need in needs))


FUNCTIONS = [
    rule(
        "Can put code into another program",
        "medium/medium",
        "T1055",
        r"^_task_for_pid$",
        r"^_mach_vm_write$",
    ),
    rule(
        "Can run a program that is only in memory, and never in a file",
        "medium/medium",
        "T1620",
        r"^_NSCreateObjectFileImageFromMemory$",
        r"^_NSLinkModule$",
    ),
    rule(
        "Can see what is typed in other programs",
        "low/medium",
        "T1056.001",
        r"^_CGEventTapCreate$",
    ),
    rule(
        "Can take pictures of the screen",
        "low/low",
        "T1113",
        r"^_CGWindowListCreateImage$|^_CGDisplayCreateImage$",
    ),
    rule(
        "Can run another program as administrator, in an outdated way",
        "low/medium",
        "T1548.004",
        r"^_AuthorizationExecuteWithPrivileges$",
    ),
    rule(
        "Can give another computer control through a command line",
        "low/low",
        "T1059.004 T1095",
        r"^_socket$",
        r"^_connect$",
        r"^_dup2$",
        r"^_exec(?:l|le|ve|v)$",
    ),
    rule("Can stop debugging", "low/low", "T1622", r"^_ptrace$"),
]
TEXTS = [
    rule(
        "Shows a window that asks for the user's password",
        "high/medium",
        "T1056.002",
        r"\bdisplay dialog\b",
        r"\bhidden answer\b",
        r"(?i)\bpassword\b",
    ),
    rule(
        "Checks whether a password is right, as password thieves do",
        "high/medium",
        "T1056.002",
        r"\bdscl\b.{0,60}\bauthonly\b",
    ),
    rule(
        "Names files where browsers and wallets keep passwords and money",
        "high/medium",
        "T1555.003",
        r"\bLogin Data\b|\blogins\.json\b",
        r"\bCookies\b|\bWeb Data\b|\bcookies\.sqlite\b",
        r"Application Support/(?:Google/Chrome|BraveSoftware|Firefox|Exodus|Coinomi|atomic|Ledger)"
        r"|\.electrum/wallets",
    ),
    rule(
        "Reads the user's keychain",
        "medium/medium",
        "T1555.001",
        r"\blogin\.keychain(?:-db)?\b"
        r"|\bsecurity (?:find-(?:generic|internet)-password|dump-keychain)",
    ),
    rule(
        "Removes the mark that makes macOS check a downloaded file",
        "medium/medium",
        "T1553.001",
        r"\bxattr\b.{0,60}com\.apple\.quarantine|\bxattr -\w*c\w* ",
    ),
    rule(
        "Turns off the protection of macOS",
        "high/medium",
        "T1562.001",
        r"\bspctl --(?:master|global)-disable\b|\bcsrutil disable\b|\btccutil reset\b.{0,40}All",
    ),
    rule(
        "Sets itself to run again by itself",
        "low/medium",
        "T1543.001",
        r"/Library/Launch(?:Agents|Daemons)/.+\.plist|\blaunchctl (?:load|bootstrap)\b",
    ),
    rule(
        "Looks for a virtual machine, where files are examined",
        "medium/medium",
        "T1497.001",
        r"\bsystem_profiler SP(?:Hardware|Memory|USB)DataType\b|\bioreg -[lr]"
        r"|\bsysctl\b.{0,20}hw\.model",
        r"(?i)\b(?:qemu|vmware|virtualbox|parallels)\b",
    ),
    rule(
        "Uses this computer to make cryptocurrency",
        "high/medium",
        "T1496",
        r"stratum\+(?:tcp|ssl|tls)://",
    ),
    rule(
        "Gives another computer control through a command line",
        "high/medium",
        "T1059.004 T1095",
        r"/dev/tcp/\S+.{0,40}0?[<>]&",
    ),
    rule(
        "Sends data to a Telegram bot, as programs that steal do",
        "medium/medium",
        "T1567",
        r"api\.telegram\.org/bot",
    ),
    rule(
        "Asks for money to give files back",
        "high/medium",
        "T1486",
        r"(?i)\byour (?:files|data|documents)\b.{0,80}\b(?:encrypted|locked|stolen)\b",
        r"(?i)\bbitcoin\b|\bmonero\b|\.onion\b|\bdecrypt(?:ion|or)\b",
    ),
]
MADE_WITH = [
    ("Go", rb"\xff Go buildinf:|Go build ID: \""),
    ("Rust", rb"/rustc/[0-9a-f]{40}|rust_panic"),
    ("Nim", rb"@NimMain|NimMainModule"),
    ("Swift", rb"__swift5_types"),
    ("Python", rb"_MEIPASS|pyi-runtime"),
]
# Rights that switch off a protection, and what for.
RIGHTS = {
    "com.apple.security.cs.disable-library-validation": "loads libraries of anybody",
    "com.apple.security.cs.allow-dyld-environment-variables": "lets others add code to it",
    "com.apple.security.cs.disable-executable-page-protection": "may change its own code",
}
