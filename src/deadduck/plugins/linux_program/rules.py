"""What the functions and texts of a Linux program suggest."""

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


# Ordinary programs use nearly all of these functions, so only combinations count.
FUNCTIONS = [
    rule(
        "Can give another computer control through a command line",
        "low/low",
        "T1059.004 T1095",
        r"^socket$",
        r"^connect$",
        r"^dup[23]$",
        r"^(?:execl|execle|execve|execv)$",
    ),
    rule(
        "Can put code into another program",
        "medium/medium",
        "T1055.008",
        r"^process_vm_writev$",
    ),
    rule("Can watch or stop debugging", "low/low", "T1622", r"^ptrace$"),
]
# A library that offers these again takes the place of the ones every program uses.
REPLACES = [
    rule(
        "Takes the place of functions that list files, as programs that hide do",
        "high/medium",
        "T1574.006 T1564.001",
        r"^(?:readdir|readdir64|getdents|getdents64)$",
        r"^(?:dlsym|syscall)$",
    ),
    rule(
        "Takes the place of functions that check passwords or accept connections",
        "high/medium",
        "T1574.006 T1556.003",
        r"^(?:accept|accept4|pam_authenticate|crypt|getspnam|pam_get_authtok)$",
        r"^(?:dlsym|syscall)$",
    ),
]
TEXTS = [
    rule(
        "Names the devices and passwords that worms try on other computers",
        "high/medium",
        "T1110.001 T1595.002",
        r"/bin/busybox\b",
        r"(?i)\b(?:xc3511|vizxv|7ujMko0|hi3518|juantech|xmhdipc|Zte521|anko|klv123)",
    ),
    rule(
        "Sends commands to small devices over the network, as worms do",
        "high/medium",
        "T1210",
        r"/bin/busybox\s+[A-Za-z]+",
        r"(?:wget|tftp|ftpget|curl)\s.{0,80}(?:https?://|-g|-l)",
        r"\bchmod\s+(?:777|\+x)",
    ),
    rule(
        "Uses this computer to make cryptocurrency",
        "high/medium",
        "T1496",
        r"stratum\+(?:tcp|ssl|tls)://|\bdonate-level\b|\brandomx\b.*\bcryptonight\b",
    ),
    rule(
        "Names the setting that makes every program load a file of its choice",
        "medium/medium",
        "T1574.006",
        r"^/etc/ld\.so\.preload$",
    ),
    rule(
        "Sets itself to run again by itself",
        "medium/medium",
        "T1053.003 T1543.002",
        r"(?:\*\s+){4}\*\s+\S*(?:/|root)|\|\s*crontab\s+-|crontab\s+-r?\s",
    ),
    rule(
        "Lets someone sign in by adding a key",
        "medium/medium",
        "T1098.004",
        r"\.ssh/authorized_keys",
        r"^ssh-(?:rsa|ed25519) AAAA|>>\s*\S*authorized_keys",
    ),
    rule(
        "Gives another computer control through a command line",
        "high/medium",
        "T1059.004 T1095",
        r"/dev/tcp/\S+.{0,40}0?[<>]&|\bnc\b.{0,40}-e\s+/bin/(?:ba)?sh",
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
]
