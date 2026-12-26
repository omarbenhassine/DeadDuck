"""Takes a firmware image apart, and looks at who can get into the device."""

import bz2
import lzma
import re
import shutil
import subprocess
import time
import zlib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from deadduck_bytes import entropy
from deadduck_parts import Part, is_firmware, parts
from deadduck_plugin import MB, SAMPLE, Result, offset, request

from deadduck.plugins.firmware import flash
from deadduck.plugins.firmware.device import look

WORK = Path("/out/work")
MAX_READ = 256 * MB
MAX_UNPACKED = 256 * MB  # one compressed part
STEP = 4096  # so little cannot become more than about 200 MB
MAX_DEPTH = 4
BLOCK = 64 * 1024
DENSE = 7.9  # bits per byte; only packed or encrypted data comes this close to 8
KERNEL = re.compile(rb"Linux version [\x20-\x7e]{5,200}")
SEVEN_ZIP = {
    "squashfs": "SquashFS",
    "cramfs": "CramFS",
    "ext": "Ext",
    "uefi": "UEFIf",
    "cpio": "Cpio",
}
LOGS = {"jffs2": flash.jffs2, "ubifs": flash.ubifs}
READERS: dict[str, Callable[[], Any]] = {
    "gzip": lambda: zlib.decompressobj(31),
    "bzip2": bz2.BZ2Decompressor,
    "xz": lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=MAX_UNPACKED),
    "lzma": lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=MAX_UNPACKED),
}


class Firmware:
    def __init__(self, data: bytes, result: Result) -> None:
        self.data = data
        self.result = result
        self.limits = request()["limits"]
        self.deadline = time.monotonic() + self.limits["seconds"] * 0.8
        self.room = int(self.limits["output_mb"] * MB * 0.4)  # files lie there twice at times
        self.files: dict[str, Path] = {}
        self.of: dict[str, Part] = {}  # which part of the sample a file came from
        self.unpacked: dict[int, bytes] = {}
        self.found: list[dict[str, Any]] = []

    def run(self) -> None:
        WORK.mkdir(parents=True, exist_ok=True)
        self.gaps(self.scan(self.data, None, "", 0))
        self.result.facts["parts"] = self.found[:500]
        device = look(self.files)
        self.result.facts.update({key: value for key, value in device.facts.items() if value})
        said: set[str] = set()
        for weak in device.weak[:100]:
            if weak.claim not in said:
                said.add(weak.claim)
                severity, confidence = weak.level.split("/")
                place = self.of[weak.file]
                where = [offset(place.start, max(place.length, 1))]
                self.result.finding(weak.claim[:480], severity, confidence, where, weak.attack)
        self.keep()
        shutil.rmtree(WORK, ignore_errors=True)

    def scan(self, data: bytes, top: Part | None, base: str, depth: int) -> list[Part]:
        """Take every part of ``data``. ``top`` is where that lies in the sample."""
        covered = []
        self.unpacked = {}
        for part in parts(data, lambda part: self.length(data, part)):
            covered.append(part)
            if self.over():
                break
            self.take(data, part, top or part, base, depth)
        return covered

    def length(self, data: bytes, part: Part) -> int:
        """Unpack a part to see where it ends. Returns 0 if it is none."""
        if part.kind not in READERS:
            self.result.incomplete(f"a part may be packed with {part.kind}, which is not read")
            return 0
        reader = READERS[part.kind]()
        content = bytearray()
        used = part.start
        try:
            while not reader.eof and used < len(data) and len(content) < MAX_UNPACKED:
                piece = data[used : used + STEP]
                content += reader.decompress(piece)
                used += len(piece)
        except Exception:  # damaged, or bytes that only look like the start of something
            if len(content) < MB:
                return 0
        if not reader.eof:
            if len(content) < MB:  # so little may have come out of anything
                return 0
            self.result.incomplete("a compressed part is damaged or too large, and was cut off")
        if not content:
            return 0
        self.unpacked[part.start] = bytes(content[:MAX_UNPACKED])
        return used - len(reader.unused_data) - part.start

    def take(self, data: bytes, part: Part, top: Part, base: str, depth: int) -> None:
        self.found.append(
            {
                "kind": part.kind,
                "offset": top.start,
                "inside": base,
                "size": part.length,
                "name": part.name[:100] if part.kind == "uimage" else "",
            }
        )
        content = data[part.start : part.end]
        name = f"{base}{part.start:#x}-{part.kind}"
        if part.kind in SEVEN_ZIP:
            self.seven_zip(content, part.kind, name, top)
        elif part.kind in LOGS:
            log = LOGS[part.kind](content)
            for path, inside in log.files():
                self.write(f"{name}/{path}", inside, top)
                if self.over():
                    break
            for missed in sorted(log.missed):
                self.result.incomplete(f"{part.kind}: {missed}")
        elif part.kind == "ubi":
            for title, inside in flash.volumes(content, int(part.name)).items():
                self.deeper(inside, top, f"{name}/{title}/", depth)
        elif part.start in self.unpacked:
            inside = self.unpacked.pop(part.start)
            if kernel := KERNEL.search(inside):
                self.result.facts["kernel"] = kernel.group().decode()
            self.write(f"{name}.unpacked", inside, top)
            if not is_firmware(inside):  # else it is taken apart as a file of its own
                self.deeper(inside, top, f"{name}/", depth)

    def deeper(self, data: bytes, top: Part, base: str, depth: int) -> None:
        if depth >= MAX_DEPTH:
            self.result.incomplete(f"parts more than {MAX_DEPTH} levels deep were not read")
            return
        kept, self.unpacked = self.unpacked, {}
        self.scan(data, top, base, depth + 1)
        self.unpacked = kept

    def seven_zip(self, content: bytes, kind: str, base: str, top: Part) -> None:
        image, folder = WORK / "image", WORK / f"{len(self.found)}"
        image.write_bytes(content)
        # -snl- leaves links out. Names are taken literally with -spd.
        command = ["7zz", "x", "-bd", "-y", "-spd", "-aou", "-snl-", f"-t{SEVEN_ZIP[kind]}"]
        try:
            done = subprocess.run(
                [*command, f"-o{folder}", "--", str(image)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=max(self.deadline - time.monotonic(), 1),
                check=False,
            )
            if done.returncode:
                self.result.incomplete(f"some files of a {kind} part could not be unpacked")
        except subprocess.TimeoutExpired:
            self.result.incomplete("time ran out while unpacking")
        image.unlink()
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.is_symlink() and path.stat().st_size:
                self.add(f"{base}/{path.relative_to(folder)}", path, top)

    def write(self, name: str, content: bytes, top: Part) -> None:
        if content:
            path = WORK / f"file-{len(self.files)}"
            path.write_bytes(content)
            self.add(name, path, top)

    def add(self, name: str, path: Path, top: Part) -> None:
        self.files[name] = path
        self.of[name] = top
        self.room -= path.stat().st_size

    def over(self) -> bool:
        if time.monotonic() > self.deadline:
            self.result.incomplete("time ran out while unpacking")
        elif self.room <= 0 or len(self.files) >= self.limits["files"]:
            self.result.incomplete("there is too much in it, so only a part was unpacked")
        else:
            return False
        return True

    def gaps(self, covered: Iterable[Part]) -> None:
        """Say where something is that nobody understood."""
        at, unknown = 0, 0
        for part in [*covered, Part("end", len(self.data), 0)]:
            for start in range(at, part.start - BLOCK + 1, BLOCK):
                if entropy(self.data[start : start + BLOCK // 4]) >= DENSE:  # enough to know
                    unknown += BLOCK
            at = part.end
        if unknown:
            self.result.facts["not_understood"] = unknown
            self.result.incomplete(
                f"about {unknown // 1024:,} KB are encrypted, or packed in an unknown way"
            )

    def keep(self) -> None:
        """Hand over the files. Programs and settings come first, in case there are too many."""
        for name in sorted(self.files, key=lambda name: (_order(self.files[name]), name)):
            if len(self.result.facts.setdefault("files", [])) < 2000:
                size = self.files[name].stat().st_size
                self.result.facts["files"].append({"name": name[:300], "size": size})
            self.files[name].rename(self.result.new_file(name))


def _order(path: Path) -> int:
    with path.open("rb") as file:
        start = file.read(4)
    return 0 if start == b"\x7fELF" or start[:2] in (b"#!", b"MZ") else 1


def main() -> None:
    result = Result()
    size = SAMPLE.stat().st_size
    if size > MAX_READ:
        result.incomplete(f"images above {MAX_READ // MB} MB are not read")
    elif size:
        Firmware(SAMPLE.read_bytes(), result).run()
    result.save()


if __name__ == "__main__":
    main()
