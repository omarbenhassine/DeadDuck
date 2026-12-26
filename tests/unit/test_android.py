import re
import struct
from pathlib import Path

import pytest

from deadduck.plugins.android.dex import Dex, decoded
from deadduck.plugins.android.package import Package
from deadduck.plugins.android.rules import MONEY
from deadduck.plugins.identify.filetype import decide
from tests.apps import (
    app,
    asking,
    code,
    hearing,
    manifest,
    package,
    resources,
    shown,
    tag,
)
from tests.bench import Bench
from tests.der import signature
from tests.findings import same
from tests.linux_programs import program

APK, DEX = "android/apk", "android/dex"
BOOT, SMS = "android.intent.action.BOOT_COMPLETED", "android.provider.Telephony.SMS_RECEIVED"
SCREEN = tag("service", name=".Eyes", permission="android.permission.BIND_ACCESSIBILITY_SERVICE")
ADMIN = tag("receiver", name=".Boss", permission="android.permission.BIND_DEVICE_ADMIN")
LISTENER = tag(
    "service", name=".Ears", permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
)
EYES = "Lcom/example/app/Eyes;"
CONTROL = [(EYES, "getRootInActiveWindow"), (EYES, "dispatchGesture")]
TEXTING = ("Landroid/telephony/SmsManager;", "sendTextMessage")


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch, "android")


def without_icon(*inside: object, permissions: tuple[str, ...] = (), target: int = 34) -> bytes:
    body = tag("application", *inside)  # type: ignore[arg-type]
    listed = [tag("uses-sdk", targetSdkVersion=target), *asking(*permissions), body]
    return package({"AndroidManifest.xml": manifest(*listed), "classes.dex": code()})


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (app(), {}),
        (app(permissions=["CAMERA", "RECORD_AUDIO", "READ_CONTACTS"]), {}),
        (app(SCREEN), {"see and control the whole screen": "low"}),
        (app(SCREEN, permissions=["RECEIVE_SMS"]), {"steal from bank accounts": "medium"}),
        (app(ADMIN), {"hard to remove": "low"}),
        (app(LISTENER), {"read all notifications": "low"}),
        (app(tag("service", enabled=False, permission="android.permission.BIND_DEVICE_ADMIN")), {}),
        (app(hearing("receiver", SMS)), {}),
        (app(hearing("receiver", SMS, priority=999)), {"before other apps": "medium"}),
        (app(hearing("receiver", BOOT)), {}),
        (without_icon(hearing("receiver", BOOT)), {"starts with the phone": "low"}),
        (
            without_icon(hearing("receiver", BOOT), permissions=("READ_SMS", "RECORD_AUDIO")),
            {"programs that spy": "medium"},
        ),
        (without_icon(permissions=("READ_SMS",), target=22), {"without asking": "low"}),
        (app(more={"assets/more.apk": app()}), {"Carries more code with it": "low"}),
        (app(more={"assets/logo.png": code()}), {"Hides code in a file": "medium"}),
        (app(more={"assets/logo.png": app()}), {"Hides code in a file": "medium"}),
        (app(more={"assets/pictures.zip": package({"a.txt": b"a"}, None)}), {}),
    ],
)
def test_what_an_app_asks_for(bench: Bench, data: bytes, expected: dict[str, str]) -> None:
    report = bench.run(data, APK)
    same(report.findings, expected)
    assert not report.missed


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (code(), {}),
        (code(methods=[TEXTING]), {"Can send text messages": "low"}),
        (code(methods=CONTROL), {"press buttons in other apps": "low"}),
        (
            code(methods=[*CONTROL, TEXTING]),
            {
                "press buttons in other apps": "low",
                "control the screen and send text messages": "medium",
                "Can send text messages": "low",
            },
        ),
        (
            code(
                methods=[
                    *CONTROL,
                    ("Landroid/media/projection/MediaProjection;", "createVirtualDisplay"),
                ]
            ),
            {"press buttons in other apps": "low", "as remote control does": "medium"},
        ),
        (code(methods=[("Ldalvik/system/DexClassLoader;", "<init>")]), {"load more code": "low"}),
        (code(methods=[("Lcom/example/Loader;", "<init>")]), {}),
        (code(texts=["https://api.telegram.org/bot123:abc/sendMessage"]), {"Telegram": "medium"}),
        (code(texts=["tel:*21*+4912345#"]), {"Redirects phone calls": "medium"}),
        (code(texts=["Your phone is locked", "Send bitcoin to"]), {"Asks for money": "high"}),
        (code(texts=["Your phone is locked"]), {}),
        (code(texts=sorted(MONEY)[:4]), {}),
        (code(texts=sorted(MONEY)[:5]), {"Names 5 banking and money apps": "high"}),
    ],
)
def test_what_code_can_do(bench: Bench, data: bytes, expected: dict[str, str]) -> None:
    report = bench.run(data, DEX)
    same(report.findings, expected)
    assert not report.missed


def test_evidence_in_code_is_the_name_itself(bench: Bench) -> None:
    data = code(methods=[TEXTING], texts=["a", "z" * 40])
    [finding] = bench.run(data, DEX).raw["findings"]
    [place] = finding["evidence"]
    assert data[place["start"] :][: place["length"]] == b"sendTextMessage"


def test_addresses_in_code(bench: Bench) -> None:
    texts = ["http://bad.example.com/a", "com.example.app", "evil.example.com", "Files.IO"]
    texts.append("http://schemas.android.com/apk/res/android")
    report = bench.run(code(texts=texts), DEX)
    assert report.indicators == {"http://bad.example.com/a", "evil.example.com"}


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("nameless", [True, False])
def test_facts(bench: Bench, *, wide: bool, nameless: bool) -> None:
    link = tag("data", scheme="https", host="app.example")
    parts = tag("application", shown(".Main"), hearing("service", "x"), link, label="@7f010000")
    files = {
        "AndroidManifest.xml": manifest(
            tag("uses-sdk", targetSdkVersion=34),
            *asking("CAMERA"),
            parts,
            wide=wide,
            nameless=nameless,
        ),
        "classes.dex": code(),
        "resources.arsc": resources("Bénk"),
        "lib/x86/libone.so": program(),
        "lib/arm64-v8a/libone.so": program(b"arm"),
        "assets/www/index.html": b"<p>",
        "res/a.png": b"\x89PNG",
    }
    report = bench.run(package(files), APK)
    facts = report.facts
    assert (facts["package"], facts["name"]) == ("com.example.app", "Bénk")
    assert facts["permissions"] == ["android.permission.CAMERA"]
    assert facts["service_list"] == ["com.example.app.Part"]
    assert facts["made_for_android"] == "34"
    assert facts["opens_links"] == ["https://app.example"]
    assert facts["processors"] == ["arm64-v8a", "x86"]
    [signer] = facts["signed_by"]
    assert (signer["scheme"], signer["name"]) == ("v2", "CN=Example")
    assert list(report.files) == [
        "AndroidManifest.txt",
        "classes.dex",
        "lib/arm64-v8a/libone.so",
        "assets/www/index.html",
    ]
    assert report.files["classes.dex"] == files["classes.dex"]
    assert b'name="android.permission.CAMERA"/>' in report.files["AndroidManifest.txt"]


def test_signers(bench: Bench) -> None:
    files = {"AndroidManifest.xml": manifest(tag("application")), "classes.dex": code()}
    same(bench.run(package(files, None), APK).findings, {"Is not signed": "low"})
    old = {**files, "META-INF/CERT.RSA": signature("Android Debug")}
    report = bench.run(package(old, "Android Debug"), APK)
    same(report.findings, {"key for tests": "low"})
    new, before = report.facts["signed_by"]
    assert (new["scheme"], before["scheme"]) == ("v2", "v1")
    assert new["sha256"] == before["sha256"]


def test_code_that_is_loaded_later(bench: Bench) -> None:
    files = {
        "AndroidManifest.xml": manifest(tag("application", shown(".Main"), name="com.shell.Stub")),
        "classes.dex": code(["com.shell.Stub"]),
    }
    report = bench.run(package(files), APK)
    same(report.findings, {"main code is not there (com.example.app.Main)": "medium"})
    assert "was not seen" in report.missed


def patched(data: bytes, name: str, *, listed: tuple[int, int] = (0, 0), own: int = 0) -> bytes:
    """Change two bytes in the list of files, and the method in front of the file itself."""
    made = bytearray(data)
    at = data.index(name.encode(), Package(data).directory) - 46
    if listed[0]:
        struct.pack_into("<H", made, at + listed[0], listed[1])
    if own:
        struct.pack_into("<H", made, struct.unpack_from("<I", data, at + 42)[0] + 8, own)
    return bytes(made)


def test_apps_that_are_broken_on_purpose(bench: Bench) -> None:
    """A phone installs these, so DeadDuck has to read them too."""
    files = {"AndroidManifest.xml": manifest(tag("application", ADMIN)), "classes.dex": code()}
    packed, stored = package(files), package(files, stored=True)
    name = "AndroidManifest.xml"
    for data, says in (
        (patched(stored, name, listed=(10, 0x1234)), "does not exist"),
        (patched(packed, name, own=0x1234), "does not exist"),
        (patched(packed, name, listed=(8, 1)), "claims to have a password"),
        (patched(stored, name, listed=(20, 7)), "gives a wrong size"),
        (package({**files, "AndroidManifest.xml/a": b"a"}), "a folder has the name of"),
    ):
        report = bench.run(data, APK)
        same(report.findings, {says: "medium", "hard to remove": "low"})
        assert "classes.dex" in report.files


def test_large_apps_are_cut_and_say_so(bench: Bench) -> None:
    more = {f"assets/{number}": program(bytes([number])) for number in range(250)}
    report = bench.run(app(more={"assets/empty.js": b"", **more}), APK)
    assert report.missed == "the app is too large, so some of its code was left out"
    assert len(report.files) == 200
    # What the list says about the size does not count.
    data = patched(app(), "classes.dex", listed=(26, 0x7FFF))
    assert "classes.dex" in bench.run(data, APK).files


def test_damaged_apps_are_answered(bench: Bench) -> None:
    bench.damage([(app(SCREEN, more={"resources.arsc": resources("a")}), APK), (code(), DEX)])
    assert "damaged" in bench.run(b"PK\x05\x06", APK).missed
    assert "damaged" in bench.run(b"dex\n035\x00" + b"\xff" * 200, DEX).missed


def test_rare_letters_in_code() -> None:
    halves = "\U0001f600".encode("utf-16-be")
    pair = "".join(chr(int.from_bytes(halves[at : at + 2], "big")) for at in (0, 2))
    raw = b"a\xc0\x80" + pair.encode("utf-8", "surrogatepass") + b"\xff"
    assert decoded(raw) == "a\x00\U0001f600\ufffd"
    assert next(Dex(code(["a.B"])).all_classes()) == "a.B"


def test_what_counts_as_an_app() -> None:
    def kind(data: bytes, guess: str) -> str:
        return decide(data, data, guess, "archive", 1)

    assert kind(app(), "zip") == kind(app(), "docx") == APK
    around = package({"base.apk": app(), "icon.png": b"a"}, None, stored=True)
    assert kind(around, "apk") == kind(around, "zip") == "archive/zip"
    assert kind(code(), "x") == DEX
    assert all(re.fullmatch(r"[\w.]+", name) for name in MONEY)
