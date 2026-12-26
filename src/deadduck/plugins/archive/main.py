"""Unpacks an archive or disk image with 7-Zip, and reports what is suspicious about it.

Files inside files are not followed here. DeadDuck gives each one back to this plugin.
"""

import re
import shutil
import subprocess
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from deadduck_names import tricks
from deadduck_plugin import SAMPLE, Result, offset, request

from deadduck.plugins.archive import pbzx, rpm

MB = 1024 * 1024
UNPACKED = Path("/out/unpacked")
LIST = Path("/tmp/names")  # noqa: S108 - private to this container
# Passwords that malware is usually shared or sent with.
COMMON_PASSWORDS = ("infected", "malware", "virus", "password", "123456", "1234", "12345", "123")
# 7-Zip opens the largest file inside these by itself, and says nothing about the others. Those
# are the scripts that run with all rights. If it is told the kind, it lists everything.
KINDS = {"linux/deb": "Ar", "macos/pkg": "Xar"}
MAX_LISTED = 2000
MAX_NAME_FINDINGS = 50
BOMB_RATIO = 200  # ordinary compression rarely goes above 100 to 1
BOMB_SIZE = 200 * MB

type Entry = dict[str, str]


def seven_zip(command: str, *options: str, password: str = "", seconds: float) -> tuple[int, str]:
    """Run 7-Zip on the sample. Names are taken literally, so none can act as a pattern."""
    arguments = ["7zz", command, "-bd", "-y", "-spd", "-sccUTF-8", f"-p{password}", *options]
    arguments += kind()
    try:
        done = subprocess.run(
            [*arguments, "--", str(SAMPLE)],
            capture_output=True,
            timeout=max(seconds, 1),
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return -1, "time limit reached"
    return done.returncode, (done.stdout + done.stderr).decode("utf-8", errors="replace")


def kind() -> list[str]:
    """What to tell 7-Zip about the kind of archive."""
    known = KINDS.get(request()["type"])
    return [f"-t{known}"] if known else []


def entries(listing: str) -> list[Entry]:
    """The files that ``7zz l -slt`` describes."""
    _, _, body = listing.partition("\n----------\n")
    found = []
    for paragraph in body.split("\n\n"):
        entry = dict(line.split(" = ", 1) for line in paragraph.splitlines() if " = " in line)
        if "Path" in entry and entry.get("Folder") != "+" and "D" not in attributes(entry):
            found.append(entry)
    return found


def attributes(entry: Entry) -> str:
    return entry.get("Attributes", "").split(" ")[0]


def number(entry: Entry, key: str) -> int:
    value = entry.get(key, "")
    return int(value) if value.isdecimal() and len(value) < 19 else 0


class Unpacker:
    def __init__(self) -> None:
        asked = request()
        self.limits: dict[str, int] = asked["limits"]
        self.passwords = [
            *asked["options"].get("passwords", []),
            *COMMON_PASSWORDS,
        ]
        # Leave time and room to send back what was unpacked.
        self.deadline: float = time.monotonic() + self.limits["seconds"] * 0.7
        self.room = self.limits["output_mb"] * MB * 0.95
        self.result = Result()
        self.data_size = SAMPLE.stat().st_size
        with SAMPLE.open("rb") as file:
            self.head = file.read(64 * MB)

    @property
    def left(self) -> float:
        return self.deadline - time.monotonic()

    def run(self) -> None:
        if self.head.startswith(pbzx.MAGIC):
            self.join_pieces()
            return
        if request()["type"] == "linux/rpm":
            self.rpm_scripts()
        password, listed = self.open()
        if listed is None:
            return
        self.describe(listed)
        locked = [entry for entry in listed if entry.get("Encrypted") == "+"]
        if locked and password is None:
            password = self.find_password(locked)
        if locked and password is None:
            self.result.incomplete(
                f"{len(locked)} of {len(listed)} files are password-protected, and no password fits"
            )
            listed = [entry for entry in listed if entry.get("Encrypted") != "+"]
        if password:
            self.result.facts["password"] = password
            self.result.finding(
                "Contents were hidden behind a password",
                "low",
                "high",
                [self.whole_header()],
                ("T1027.013",),
            )
        if listed:
            self.unpack(listed, password or "")

    def rpm_scripts(self) -> None:
        try:
            for name, script in rpm.scripts(self.head):
                self.result.new_file(f"{name}.sh").write_bytes(script)
        except ValueError as error:
            self.result.incomplete(f"the scripts of the package could not be read: {error}")

    def join_pieces(self) -> None:
        """Make an ordinary archive of what Apple packed. It comes back here as its own file."""
        used = 0
        path = self.result.new_file("contents.cpio", "unpacked")
        with path.open("wb") as target, SAMPLE.open("rb") as source:
            try:
                for piece in pbzx.pieces(source):
                    used += len(piece)
                    if used > self.room or self.left <= 0:
                        self.result.incomplete("the package is too large, so only a part was read")
                        break
                    target.write(piece)
            except ValueError as error:
                self.result.incomplete(f"the package is damaged: {error}")

    def open(self) -> tuple[str | None, list[Entry] | None]:
        """List the contents. Some archives need the password even for that."""
        code, text = seven_zip("l", "-slt", seconds=self.left)
        if code == 0 or "\n----------\n" in text:
            if code != 0:
                self.result.incomplete("the archive is damaged, so some contents may be missing")
            return None, entries(text)
        if "encrypted" in text.lower() or "wrong password" in text.lower():
            for password in self.passwords:
                code, text = seven_zip("l", "-slt", password=password, seconds=self.left)
                if code == 0:
                    return password, entries(text)
            self.result.incomplete("the list of files is password-protected, and no password fits")
        elif code == -1:
            self.result.incomplete("time ran out while reading the list of files")
        else:
            self.result.incomplete("7-Zip cannot open this file; it may be damaged or unsupported")
        return None, None

    def find_password(self, locked: list[Entry]) -> str | None:
        smallest = min(locked, key=lambda entry: number(entry, "Size"))
        for password in self.passwords:
            LIST.write_text(smallest["Path"], encoding="utf-8")
            code, _ = seven_zip("t", f"-i@{LIST}", password=password, seconds=self.left)
            if code == 0:
                return password
        return None

    def describe(self, listed: list[Entry]) -> None:
        total = sum(number(entry, "Size") for entry in listed)
        self.result.facts.update(
            {
                "count": len(listed),
                "unpacked_size": total,
                "files": [
                    {
                        "name": entry["Path"][:300],
                        "size": number(entry, "Size"),
                        "modified": entry.get("Modified", "")[:19],
                        "encrypted": entry.get("Encrypted") == "+",
                    }
                    for entry in listed[:MAX_LISTED]
                ],
            }
        )
        if total > BOMB_SIZE and total > self.data_size * BOMB_RATIO:
            self.result.finding(
                f"Expands {total // max(self.data_size, 1):,} times, to {total // MB:,} MB,"
                " like an archive made to exhaust the computer",
                "medium",
                "medium",
                [self.whole_header()],
                ("T1499",),
            )
        found = 0
        for entry in listed:
            for claim, severity, attack in tricks(entry["Path"]):
                found += 1
                if found <= MAX_NAME_FINDINGS:
                    where = self.where(entry["Path"])
                    self.result.finding(claim, severity, "medium", [where], attack)
        if found > MAX_NAME_FINDINGS:
            self.result.incomplete(f"only the first {MAX_NAME_FINDINGS} odd names were reported")

    def whole_header(self) -> dict[str, Any]:
        return offset(0, min(self.data_size, 32))

    def where(self, name: str) -> dict[str, Any]:
        """Where the archive stores this name, or its header if the name itself is packed."""
        for path in (name, name.replace("\\", "/")):
            for encoding in ("utf-8", "utf-16-le"):
                text = path.encode(encoding, errors="replace")
                if text and (start := self.head.find(text)) >= 0:
                    return offset(start, len(text))
        return self.whole_header()

    def unpack(self, listed: list[Entry], password: str) -> None:
        if len(listed) < self.result.facts["count"]:
            names = "\n".join(entry["Path"] for entry in listed if "\n" not in entry["Path"])
            LIST.write_text(names, encoding="utf-8")
            chosen = [f"-i@{LIST}"]
        else:
            chosen = []
        # -aou renames files that share a name, and -snl- leaves links out.
        arguments = [
            "7zz",
            "x",
            "-bd",
            "-y",
            "-spd",
            "-aou",
            "-snl-",
            f"-p{password}",
            *kind(),
            *chosen,
        ]
        process = subprocess.Popen(
            [*arguments, f"-o{UNPACKED}", "--", str(SAMPLE)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        stopped = ""
        while not stopped:
            try:
                process.wait(0.1)
                break
            except subprocess.TimeoutExpired:
                stopped = self.over_limit(files_in(UNPACKED))
        files = files_in(UNPACKED)
        if stopped:
            process.kill()
            process.wait()
            files = files_in(UNPACKED)
            if files:  # The newest one was still being written.
                files.remove(max(files, key=lambda path: path.stat().st_mtime_ns))
        elif stopped := self.over_limit(files):
            pass
        elif process.returncode != 0:
            self.result.incomplete("some files could not be unpacked, or are damaged")
        if stopped:
            self.result.incomplete(stopped)
        self.keep(files)

    def over_limit(self, files: list[Path]) -> str:
        if self.left <= 0:
            return "time ran out while unpacking"
        if len(files) > self.limits["files"]:
            return f"unpacking stopped at {self.limits['files']} files"
        if sum(path.stat().st_size for path in files) > self.room:
            return f"unpacking stopped at {self.limits['output_mb']} MB"
        return ""

    def keep(self, files: Iterable[Path]) -> None:
        used = 0
        for count, path in enumerate(files):
            used += path.stat().st_size
            if count >= self.limits["files"] or used > self.room:
                break
            name = str(path.relative_to(UNPACKED))
            path.rename(self.result.new_file(re.sub(r"^sample~?$", "(unnamed)", name)))
        shutil.rmtree(UNPACKED, ignore_errors=True)


def files_in(folder: Path) -> list[Path]:
    """Ordinary files with contents, in a fixed order."""
    found = []
    for parent, _, names in folder.walk():
        for name in names:
            path = parent / name
            if path.is_file() and not path.is_symlink():
                found.append(path)
    return sorted(found)


def main() -> None:
    unpacker = Unpacker()
    unpacker.run()
    unpacker.result.save()


if __name__ == "__main__":
    main()
