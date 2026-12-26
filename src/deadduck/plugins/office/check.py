"""What the checks of all kinds of document share: findings, and the files that come out."""

import io
from typing import Any

import msoffcrypto
from cryptography.exceptions import UnsupportedAlgorithm
from deadduck_names import DANGEROUS, tricks
from deadduck_plugin import Result, offset, request

from deadduck.plugins.office import vba
from deadduck.plugins.office.package import Embedded

MB = 1024 * 1024
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# Excel opens files locked with this password without asking, so attackers use it.
EXCEL_PASSWORD = "VelvetSweatshop"  # noqa: S105


class Check:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.result = Result()
        self.limits: dict[str, int] = request()["limits"]
        self._left = int(self.limits["output_mb"] * MB * 0.95)
        self._files = 0

    def add(self, claim: str, level: str, where: dict[str, Any], *attack: str) -> None:
        severity, confidence = level.split("/")
        self.result.finding(claim[:480], severity, confidence, [where], attack)

    def start(self) -> dict[str, Any]:
        return offset(0, min(len(self.data), 512))

    def find(self, *values: bytes) -> dict[str, Any]:
        """Where the file holds one of these, or its start if they are packed."""
        for value in values:
            if value and (start := self.data.find(value)) >= 0:
                return offset(start, len(value))
        return self.start()

    def save(self, name: str, content: bytes, how: str = "extracted") -> None:
        if not content:
            return
        self._files += 1
        if self._files > self.limits["files"] or len(content) > self._left:
            self.result.incomplete("the document holds more than fits, so parts were left out")
            return
        self._left -= len(content)
        self.result.new_file(name, how).write_bytes(content)

    def embedded(self, item: Embedded, where: dict[str, Any]) -> None:
        """A file that opens when the reader double-clicks its picture."""
        for claim, severity, attack in tricks(item.name):
            self.add(claim, f"{severity}/medium", where, *attack)
        program = item.content[:2] == b"MZ"
        if DANGEROUS.search(item.name) or program:
            self.add(
                f"Carries a file that runs when the reader clicks it: {item.name}",
                "high/medium",
                where,
                "T1204.002",
                "T1027.009",
            )
        self.save(item.name, item.content)

    def macros(self, found: list[vba.Macro], where: dict[str, Any]) -> None:
        if not found:
            return
        self.result.facts["macros"] = [
            {"name": macro.name[:200], "letters": len(macro.source)} for macro in found[:500]
        ]
        self.add("Contains macros", "info/high", where)
        for sign in vba.judge(found):
            self.add(sign.claim, f"{sign.severity}/{sign.confidence}", where, *sign.attack)
        for macro in found:
            if code := "\n".join(
                line
                for line in macro.source.replace("\r\n", "\n").split("\n")
                if not line.startswith("Attribute VB_")
            ).strip():
                self.save(f"{macro.name}.vba", (code + "\n").encode("utf-8", "replace"))


def unlock(check: Check) -> bytes | None:
    """The document without its password, or None after saying that no password fits."""
    passwords = [EXCEL_PASSWORD, *request()["options"].get("passwords", [])]
    for password in passwords:
        opened = io.BytesIO()
        try:
            file = msoffcrypto.OfficeFile(io.BytesIO(check.data))
            file.load_key(password=password, verify_password=True)
            file.decrypt(opened)
        except UnsupportedAlgorithm:
            check.result.incomplete("the document uses an encryption that cannot be read")
            return None
        except Exception:  # noqa: S112 - a wrong password raises many kinds of error
            continue
        check.result.facts["password"] = password
        if password == EXCEL_PASSWORD:
            check.add(
                "Locked with a password that Excel tries by itself, which hides it from scanners",
                "high/medium",
                check.start(),
                "T1027.013",
            )
        return opened.getvalue()
    check.result.incomplete("the document is password-protected, and no password fits")
    return None
