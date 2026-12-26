"""What the files of a device say about who can get into it."""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SMALL = 256 * 1024  # settings and start-up scripts are never larger
START = re.compile(r"(?:^|/)etc/(?:init\.d/|rc|inittab$|profile$|cron|systemd/)")
TELNET = re.compile(r"(?m)^(?!\s*#)[^\r\n]*\b(?:telnetd|utelnetd)\b[^\r\n]*")
NO_PASSWORD = re.compile(r"-l\s*[\"']?/bin/(?:[a-z]*sh)\b")
KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
HASH = re.compile(r"\$\w+\$[^:]{8,}|[./0-9A-Za-z]{13}|_[./0-9A-Za-z]{19}")


@dataclass(frozen=True)
class Weak:
    claim: str
    level: str
    file: str
    attack: tuple[str, ...] = ()


@dataclass
class Device:
    facts: dict[str, Any] = field(default_factory=dict)
    weak: list[Weak] = field(default_factory=list)


def look(files: Mapping[str, Path]) -> Device:
    device = Device()
    accounts: dict[str, str] = {}
    starts = []
    for name, path in files.items():
        if path.stat().st_size > SMALL:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if name.endswith(("etc/passwd", "etc/shadow", "etc/passwd-", "etc/shadow-")):
            device.weak += _accounts(name, text, accounts)
        if KEY.search(text):
            claim = f"Holds a private key: {name}"
            device.weak.append(Weak(claim, "low/high", name, ("T1552.004",)))
        if name.endswith("/authorized_keys") and "ssh-" in text:
            claim = f"Lets in whoever has a certain SSH key: {name}"
            device.weak.append(Weak(claim, "low/high", name, ("T1098.004",)))
        if START.search(name):
            starts.append(name)
            device.weak += _telnet(name, text)
        if name.endswith(("etc/os-release", "etc/openwrt_release", "etc/version", "etc/issue")):
            device.facts.setdefault("says", {})[name[-200:]] = text.strip()[:500]
    device.facts["accounts"] = dict(sorted(accounts.items())[:100])
    device.facts["starts"] = [name[-200:] for name in sorted(starts)][:300]
    return device


def _accounts(name: str, text: str, accounts: dict[str, str]) -> Iterator[Weak]:
    for line in text.splitlines()[:1000]:
        parts = line.split(":")
        if len(parts) < 4 or not parts[0]:
            continue
        user, secret = parts[0][:60], parts[1]
        if HASH.fullmatch(secret):
            accounts[user] = "has a fixed password"
            claim = f"Has a fixed password for {user}: {name}"
            yield Weak(claim, "low/high", name, ("T1078.001",))
        elif not secret:
            accounts[user] = "needs no password"
            claim = f"The account {user} needs no password: {name}"
            yield Weak(claim, "low/high", name, ("T1078.001",))
        else:
            accounts.setdefault(user, "has no password in this file")


def _telnet(name: str, text: str) -> Iterator[Weak]:
    for found in TELNET.finditer(text):
        if NO_PASSWORD.search(found.group()):
            claim = f"Opens a command line to anybody on the network, without a password: {name}"
            yield Weak(claim, "medium/medium", name, ("T1059.004", "T1133"))
        else:
            claim = f"Starts Telnet, which sends passwords unprotected: {name}"
            yield Weak(claim, "low/medium", name, ("T1133",))
        return
