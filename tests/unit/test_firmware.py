import gzip
import lzma
import random
import struct
from pathlib import Path

import pytest
from deadduck_parts import is_firmware, parts

from deadduck.plugins.firmware import flash
from deadduck.plugins.firmware.device import look
from tests.bench import Bench, Report
from tests.devices import jffs2, jffs2_name, ramdisk, ubi, ubifs, uimage

IMAGE = "firmware/image"
HASH = "$1$abcdefgh$1234567890123456789012"
FILES = {
    "etc/shadow": f"root:{HASH}:0:0:99999:7:::\nnobody:*:0:0::::\n".encode(),
    "etc/init.d/rcS": b"#!/bin/sh\ntelnetd -l /bin/sh &\n",
    "usr/share/big": bytes(range(256)) * 60,
}
CLAIMS = {
    "Has a fixed password for root": "low",
    "Opens a command line to anybody on the network, without a password": "medium",
}


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    monkeypatch.setattr("deadduck.plugins.firmware.main.WORK", tmp_path / "work")
    return Bench(tmp_path, monkeypatch, "firmware")


def noise(size: int) -> bytes:
    return random.Random(5).randbytes(size)  # noqa: S311 - repeatable, not secret


def claims(report: Report) -> dict[str, str]:
    return {claim.partition(": ")[0]: level for claim, level in report.findings.items()}


@pytest.mark.parametrize(
    ("image", "base"),
    [
        (jffs2(FILES), "0x0-jffs2/"),
        (jffs2(FILES, ">"), "0x0-jffs2/"),
        (jffs2(FILES, packing=0), "0x0-jffs2/"),
        (ubifs(FILES), "0x0-ubifs/"),
        (ubifs(FILES, packing=0), "0x0-ubifs/"),
        (ubi({"boot": b"", "rootfs": ubifs(FILES)}), "0x0-ubi/rootfs/0x0-ubifs/"),
        (bytes(300) + jffs2(FILES), "0x12c-jffs2/"),
    ],
)
def test_file_systems(bench: Bench, image: bytes, base: str) -> None:
    report = bench.run(image, IMAGE)
    assert report.files == {base + name: content for name, content in FILES.items()}
    assert (claims(report), report.missed) == (CLAIMS, "")
    assert report.facts["accounts"]["root"] == "has a fixed password"
    assert report.facts["starts"] == [base + "etc/init.d/rcS"]


def test_a_kernel_in_front_of_the_files(bench: Bench) -> None:
    kernel = b"Linux version 5.10.1 (someone@example)\x00" + bytes(5000)
    front = noise(100) + uimage(lzma.compress(kernel, lzma.FORMAT_ALONE), "Router")
    image = front + b"\xff" * 500 + jffs2(FILES)
    report = bench.run(image, IMAGE)
    assert [(part["kind"], part["name"]) for part in report.facts["parts"]] == [
        ("uimage", "Router"),
        ("lzma", ""),
        ("jffs2", ""),
    ]
    assert report.facts["kernel"] == "Linux version 5.10.1 (someone@example)"
    assert report.files["0xa4-lzma.unpacked"] == kernel
    [first, *_] = report.raw["findings"]
    assert first["evidence"][0]["start"] == image.index(b"\x85\x19\x01\xe0")


def test_layers_inside_each_other(bench: Bench) -> None:
    image = uimage(gzip.compress(b"kernel" + gzip.compress(b"settings of the device")))
    files = bench.run(image, IMAGE).files
    assert files["0x40-gzip/0x6-gzip.unpacked"] == b"settings of the device"
    deep = b"the end"
    for _ in range(9):
        deep = gzip.compress(deep)
    assert "levels deep" in bench.run(deep, IMAGE).missed


def test_a_kernel_that_is_cut_off(bench: Bench) -> None:
    packed = lzma.compress(noise(3 << 20), lzma.FORMAT_ALONE)
    report = bench.run(uimage(packed[: 2 << 20]), IMAGE)
    assert "damaged or too large" in report.missed
    assert len(report.files["0x40-lzma.unpacked"]) > 1 << 20


def test_what_nobody_can_read_is_said(bench: Bench) -> None:
    report = bench.run(noise(200_000) + jffs2(FILES), IMAGE)
    assert "about 192 KB are encrypted" in report.missed
    assert "packing 99" in bench.run(ubifs(FILES, packing=3), IMAGE).missed


def test_the_newest_entry_counts() -> None:
    deleted = jffs2_name("<", 1, 9, 0, b"b", 8)
    renamed = jffs2_name("<", 1, 9, 100, b"c", 8)
    log = flash.jffs2(deleted + renamed + jffs2({"a": b"one", "b": b"two"}))
    assert dict(log.files()) == {"a": b"one", "c": b"one"}


def test_folders_in_a_circle_come_to_an_end() -> None:
    circle = jffs2_name("<", 6, 1, 5, b"a", 4) + jffs2_name("<", 5, 1, 6, b"b", 4)
    log = flash.jffs2(circle + jffs2_name("<", 5, 1, 7, b"file", 8))
    assert dict(log.files()) == {}
    log = flash.jffs2(jffs2_name("<", 77, 1, 7, b"file", 8))
    assert dict(log.files()) == {"lost/file": b""}


def test_packings_of_jffs2() -> None:
    assert flash.unpack(1, b"", 10) == bytes(10)
    assert flash.unpack(2, b"a\x00b\x00a\x02", 5) == b"ababa"
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x2000, "lc": 0, "lp": 0, "pb": 0}]
    packed = lzma.compress(b"hello" * 20, lzma.FORMAT_RAW, filters=filters)
    assert flash.unpack(8, packed, 100) == b"hello" * 20
    with pytest.raises(flash.NotReadError):
        flash.unpack(3, b"", 1)


@pytest.mark.parametrize(
    ("data", "kinds"),
    [
        (ramdisk({"init": b"#!/bin/sh\n"}), ["cpio"]),
        (b"hsqs" + bytes(200), []),
        (b"UBI#\x01" + bytes(200), []),
        (b"\x85\x19\x01\xe0" + bytes(200), []),
        (b"\x27\x05\x19\x56" + bytes(200), []),
        (b"\x1f\x8b\x08\x00" + bytes(200), []),
        (noise(300_000), []),
    ],
)
def test_a_beginning_alone_proves_nothing(data: bytes, kinds: list[str]) -> None:
    assert [part.kind for part in parts(data)] == kinds
    assert not is_firmware(data)


def test_what_makes_a_firmware() -> None:
    squashfs = bytearray(5000)
    struct.pack_into(
        "<4s2I2IHHHHHHQQ", squashfs, 0, b"hsqs", 1, 0, 1 << 17, 0, 1, 17, 0, 1, 4, 0, 0, 4100
    )
    [part] = parts(bytes(50) + squashfs)
    assert (part.kind, part.start, part.length) == ("squashfs", 50, 5000)
    for data in (squashfs, uimage(b"x"), jffs2(FILES), ubi({"a": b"b"}), ubifs(FILES)):
        assert is_firmware(bytes(data))


@pytest.mark.parametrize(
    ("name", "text", "claim"),
    [
        ("etc/passwd", "root::0:0::/:/bin/sh", "The account root needs no password"),
        ("etc/passwd", "root:x:0:0::/:/bin/sh", ""),
        ("etc/passwd", "admin:Ab1cdefGhijkL:0:0::/:", "Has a fixed password for admin"),
        ("etc/init.d/S50", "telnetd -F\n", "Starts Telnet, which sends passwords unprotected"),
        ("etc/init.d/S50", "# telnetd -F\n", ""),
        ("usr/share/doc", "telnetd -l /bin/sh", ""),
        ("etc/a.pem", "-----BEGIN RSA PRIVATE KEY-----", "Holds a private key"),
        ("root/.ssh/authorized_keys", "ssh-rsa AAAA a", "Lets in whoever has a certain SSH key"),
    ],
)
def test_who_can_get_in(tmp_path: Path, name: str, text: str, claim: str) -> None:
    path = tmp_path / "file"
    path.write_text(text)
    found = [weak.claim.partition(": ")[0] for weak in look({name: path}).weak]
    assert found == ([claim] if claim else [])


def test_damaged_images_get_an_answer(bench: Bench) -> None:
    good = [ubi({"a": ubifs(FILES)}), jffs2(FILES), uimage(gzip.compress(b"a" * 5000))]
    bench.damage([(image, IMAGE) for image in good], times=15)
