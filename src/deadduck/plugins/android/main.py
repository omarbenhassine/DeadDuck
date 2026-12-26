"""Reads what an Android app asks for, who signed it, what it hides, and what its code can do."""

import re
from collections.abc import Iterable, Iterator

from deadduck_bytes import entropy
from deadduck_plugin import MB, SAMPLE, Result, offset, request
from deadduck_text import indicators

from deadduck.plugins.android import signature
from deadduck.plugins.android.binary_xml import Element, Resources, as_text, read_xml
from deadduck.plugins.android.dex import Dex
from deadduck.plugins.android.package import File, Package
from deadduck.plugins.android.rules import MANY_MONEY, METHODS, MONEY, TEXTS, Rule

MAX_READ = 512 * MB
MAX_XML = 32 * MB
MAX_CODE = 128 * MB  # one file of code
MAX_LISTED = 1000
MAX_SCRIPTS = 50
MAX_INDICATORS = 1000
MANIFEST = "AndroidManifest.xml"
CODE = re.compile(r"classes\d*\.dex")
SCRIPT = re.compile(r"\.(?:js|html?|sh|py|lua|php)$", re.I)
# The kinds of processor that a program is made for, the most usual one first.
PROCESSORS = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86")
PARTS = ("activity", "activity-alias", "service", "receiver", "provider")
MAIN, LAUNCHER = "android.intent.action.MAIN", "android.intent.category.LAUNCHER"
STARTS = "android.intent.action.BOOT_COMPLETED"
SMS = "android.provider.Telephony.SMS_RECEIVED"
EARLY = 500  # ordinary apps leave the order alone
PRIVATE = {
    f"android.permission.{name}"
    for name in (
        *("READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG"),
        *("RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "PROCESS_OUTGOING_CALLS"),
    )
}
# Package names begin like this, and would otherwise pass for addresses on the internet.
PACKAGE = re.compile(r"(?:com|org|net|io|android|androidx|java|javax|kotlin|kotlinx|de|dev|app)\.")

type Place = tuple[int, int]


class App:
    def __init__(self, data: bytes, result: Result) -> None:
        self.data = data
        self.result = result
        self.package = Package(data)
        self.files: dict[str, File] = {}
        for file in self.package.files:
            self.files.setdefault(file.name, file)  # the first one counts, as on a phone
        self.code = [file for name, file in self.files.items() if CODE.fullmatch(name)]

    def run(self) -> None:
        if self.package.damaged:
            self.result.incomplete("the app's ZIP is damaged, so some contents may be missing")
        for step in (self.tricks, self.manifest, self.signers, self.contents):
            try:
                step()
            except Exception as error:
                self.result.incomplete(f"{step.__name__} could not be read: {error}"[:200])

    def add(self, claim: str, level: str, places: Iterable[Place], attack: str = "") -> None:
        add(self.result, len(self.data), claim, level, places, tuple(attack.split()))

    def tricks(self) -> None:
        """What makes other tools give up on the app, while a phone installs it."""
        for file in (*self.code, *(self.files.get(n) for n in (MANIFEST, "resources.arsc"))):
            if file and file.odd:
                claim = (
                    f"Is broken on purpose, so that tools cannot read it: {file.name} {file.odd}"
                )
                self.add(claim, "medium/high", [file.place], "T1406")
        for name in self.files:
            if name.startswith((f"{MANIFEST}/", "classes.dex/", "resources.arsc/")):
                claim = (
                    "Is broken on purpose, so that tools cannot read it: a folder has the name of"
                )
                claim += f" {name.partition('/')[0]}"
                self.add(claim, "medium/high", [self.files[name].place], "T1406")
                break

    # What the app asks for

    def manifest(self) -> None:
        file = self.files.get(MANIFEST)
        top = read_xml(self.package.read(file, MAX_XML)) if file else None
        if file is None or top is None or top.tag != "manifest":
            self.result.incomplete("the app's manifest is missing or damaged")
            return
        self.where = file.place
        self.result.new_file("AndroidManifest.txt", "decompiled").write_text(
            as_text(top), encoding="utf-8", errors="replace"
        )
        table = self.files.get("resources.arsc")
        self.resources = Resources(self.package.read(table, MAX_CODE)) if table else None
        self.name = top.text("package")
        self.asked = {
            item.text("name") for item in top.all("uses-permission", "uses-permission-sdk-23")
        }
        self.parts = [part for part in top.all(*PARTS) if part.values.get("enabled") is not False]
        self.describe(top)
        self.judge(top)
        if self.code:
            self.missing(top)

    def text(self, element: Element | None, name: str) -> str:
        value = element.text(name) if element else ""
        if value.startswith("@0x") and self.resources:
            return self.resources.text(value) or value
        return value

    def full(self, name: str) -> str:
        """The name of a class, which the manifest may shorten."""
        if name.startswith("."):
            return self.name + name
        return name if "." in name or not name else f"{self.name}.{name}"

    def hears(self, part: Element, *actions: str) -> bool:
        return any(item.text("name") in actions for item in part.all("action", "category"))

    def describe(self, top: Element) -> None:
        app = next(iter(top.all("application")), None)
        uses = next(iter(top.all("uses-sdk")), None)
        listed: dict[str, list[str]] = {}
        for part in top.all(*PARTS):
            listed.setdefault(part.tag, []).append(self.full(part.text("name"))[:200])
        links = {
            f"{item.text('scheme')}://{self.text(item, 'host')}"
            for item in top.all("data")
            if item.text("scheme")
        }
        self.result.facts.update(
            {
                "package": self.name[:200],
                "name": self.text(app, "label")[:200],
                "version": self.text(top, "versionName")[:100],
                "version_code": top.text("versionCode")[:40],
                "oldest_android": uses.text("minSdkVersion")[:40] if uses else "",
                "made_for_android": uses.text("targetSdkVersion")[:40] if uses else "",
                "permissions": sorted(name[:200] for name in self.asked)[:MAX_LISTED],
                "opens_links": sorted(link[:200] for link in links)[:MAX_LISTED],
                "for_debugging": bool(app and app.values.get("debuggable") is True),
                **{f"{tag}_list": names[:MAX_LISTED] for tag, names in listed.items()},
            }
        )

    def judge(self, top: Element) -> None:
        guards = {
            part.text("permission").removeprefix("android.permission.") for part in self.parts
        }
        reads_sms = self.asked & {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"}
        here = [self.where]
        if "BIND_ACCESSIBILITY_SERVICE" in guards:
            if reads_sms:
                claim = "Asks to control the screen and to read text messages"
                claim += ", as programs that steal from bank accounts do"
                self.add(claim, "medium/medium", here, "T1453")
            else:
                self.add("Asks to see and control the whole screen", "low/medium", here, "T1453")
        if "BIND_DEVICE_ADMIN" in guards:
            claim = "Asks to manage the phone, which makes the app hard to remove"
            self.add(claim, "low/medium", here, "T1626.001")
        if "BIND_NOTIFICATION_LISTENER_SERVICE" in guards:
            self.add("Asks to read all notifications", "low/medium", here, "T1517")
        for item in top.all("intent-filter"):
            order = item.values.get("priority", 0)
            if isinstance(order, int) and order >= EARLY and self.hears(item, SMS):
                claim = "Wants to see text messages before other apps do"
                self.add(claim, "medium/medium", here, "T1636.004")
                break
        shown = any(
            self.hears(item, MAIN) and self.hears(item, LAUNCHER)
            for part in self.parts
            for item in part.all("intent-filter")
        )
        private = self.asked & PRIVATE
        if not shown and any(self.hears(part, STARTS) for part in self.parts):
            claim = "Has no icon, and starts with the phone"
            if len(private) > 1:
                claim += ". It can also read personal data, as programs that spy do"
            level = "medium/medium" if len(private) > 1 else "low/medium"
            self.add(claim, level, here, "T1628.001")
        uses = next(iter(top.all("uses-sdk")), None)
        made_for = (
            uses.values.get("targetSdkVersion", uses.values.get("minSdkVersion")) if uses else 1
        )
        if isinstance(made_for, int) and made_for < 23 and private:
            claim = "Is made for Android 5 or older, which grants all rights without asking"
            self.add(claim, "low/medium", here)

    def missing(self, top: Element) -> None:
        """Whether the code that the manifest names is there at all."""
        present: set[str] = set()
        for file in self.code:
            try:
                present.update(Dex(self.package.read(file, MAX_CODE)).all_classes())
            except ValueError:
                return  # the file is looked at on its own, and says so then
        self.result.facts["classes"] = len(present)
        wanted = [app.text("name") for app in top.all("application")]
        wanted += [
            part.text("name")
            for part in self.parts
            if part.tag == "activity" and self.hears(part, LAUNCHER)
        ]
        gone = [name for name in map(self.full, wanted) if name and name not in present]
        if gone:
            claim = (
                f"Its main code is not there ({gone[0]}), so it is loaded only when the app runs"
            )
            self.add(claim[:480], "medium/medium", [self.where, self.code[0].place], "T1406.002")
            self.result.incomplete("the main code is packed or loaded later, so it was not seen")

    # Who made it

    def signers(self) -> None:
        found = signature.in_block(self.data, self.package.directory)
        for name, file in self.files.items():
            if re.fullmatch(r"META-INF/[^/]+\.(?:RSA|DSA|EC)", name, re.I):
                content = self.package.read(file, MB)
                if signer := signature.in_file(content, *file.place):
                    found.append(signer)
        self.result.facts["signed_by"] = [
            {"scheme": item.scheme, "sha256": item.sha256, "name": item.subject}
            for item in found[:20]
        ]
        if not found:
            self.add("Is not signed, so no phone installs it like this", "low/medium", [(0, 4)])
        for item in found:
            if "CN=Android Debug" in item.subject or "E=android@android.com" in item.subject:
                claim = "Is signed with a key for tests, so nobody vouches for it"
                self.add(claim, "low/medium", [(item.start, item.length)])
                break

    # What is inside

    def contents(self) -> None:
        limits = request()["limits"]
        room = limits["output_mb"] * MB * 0.9
        self.result.facts["files"] = len(self.files)
        left = limits["files"] - 1  # one is for the manifest
        for file in self.wanted():
            content = self.package.read(file, MAX_CODE)
            room -= len(content)
            if room < 0 or not left:
                self.result.incomplete("the app is too large, so some of its code was left out")
                break
            if content:
                self.result.new_file(file.name).write_bytes(content)
                left -= 1
            elif file.size:
                self.result.incomplete(f"{file.name[:100]} is damaged")

    def wanted(self) -> Iterator[File]:
        yield from self.code
        scripts = 0
        made_for = {name.split("/")[1] for name in self.files if re.match(r"lib/[^/]+/.", name)}
        processor = next((name for name in PROCESSORS if name in made_for), "")
        if made_for:
            self.result.facts["processors"] = sorted(name[:40] for name in made_for)[:20]
        for name, file in self.files.items():
            if CODE.fullmatch(name) or name.endswith("/"):
                continue
            begin = self.package.begin(file)
            if (
                name.startswith("lib/")
                and name.split("/")[1] != processor
                and begin[:4] == b"\x7fELF"
            ):
                continue  # the same again, for another processor
            if begin[:4] == b"\x7fELF":
                yield file
            elif begin[:4] == b"dex\n" or (begin[:4] == b"PK\x03\x04" and self.is_app(file)):
                self.carried(file)
                yield file
            elif SCRIPT.search(name):
                scripts += 1
                if scripts <= MAX_SCRIPTS:
                    yield file
        if scripts > MAX_SCRIPTS:
            self.result.incomplete(f"only the first {MAX_SCRIPTS} of {scripts} scripts were read")

    def is_app(self, file: File) -> bool:
        names = {inner.name for inner in Package(self.package.read(file, MAX_CODE)).files}
        return MANIFEST in names or "classes.dex" in names

    def carried(self, file: File) -> None:
        shown = file.name.lower().endswith((".apk", ".dex", ".jar", ".zip"))
        if shown:
            claim, level = f"Carries more code with it: {file.name}", "low/medium"
        else:
            claim, level = f"Hides code in a file with another name: {file.name}", "medium/medium"
        self.add(claim[:480], level, [file.place], "T1406")


def add(
    result: Result,
    size: int,
    claim: str,
    level: str,
    places: Iterable[Place],
    attack: tuple[str, ...],
) -> None:
    severity, confidence = level.split("/")
    where = []
    for start, length in places:
        start = min(max(start, 0), size - 1)
        where.append(offset(start, max(1, min(length, size - start))))
    result.finding(claim, severity, confidence, where, attack)


def read_code(data: bytes, result: Result) -> None:
    try:
        dex = Dex(data)
    except ValueError as error:
        result.incomplete(f"the code is damaged: {error}")
        return
    methods: dict[int, dict[str, Place]] = {}
    count = 0
    for start, length, name in dex.all_methods():
        count += 1
        _collect(METHODS, methods, name, (start, length))
    texts: dict[int, dict[str, Place]] = {}
    money: dict[str, Place] = {}
    found = 0
    for start, text in dex.all_texts():
        place = (start, max(1, len(text.encode("utf-8", "replace"))))
        _collect(TEXTS, texts, text[:2000], place)
        if text in MONEY:
            money[text] = place
        for kind, value in indicators(text) if "." in text or ":" in text else ():
            if kind == "domain" and (value != value.lower() or PACKAGE.match(value)):
                continue
            found += 1
            if found <= MAX_INDICATORS:
                result.indicator(kind, value, "text in the code")
    if found > MAX_INDICATORS:
        result.incomplete(f"only the first {MAX_INDICATORS} possible indicators were kept")
    result.facts.update(
        {
            "classes": dex.classes,
            "methods": count,
            "texts": dex.texts,
            "entropy": entropy(data[:MAX_CODE]),
            "money_apps": sorted(money),
        }
    )
    for rules, matches in ((METHODS, methods), (TEXTS, texts)):
        for number, names in sorted(matches.items()):
            needs = rules[number].needs
            fits = [next((name for name in names if need.search(name)), None) for need in needs]
            if all(fits):
                places = [names[name] for name in dict.fromkeys(fits) if name]
                rule = rules[number]
                add(result, len(data), rule.claim, rule.level, places, rule.attack)
    if len(money) >= MANY_MONEY:
        claim = f"Names {len(money)} banking and money apps, as programs that steal passwords do"
        add(result, len(data), claim, "high/medium", list(money.values())[:10], ("T1417.002",))


def _collect(
    rules: list[Rule], found: dict[int, dict[str, Place]], text: str, place: Place
) -> None:
    for number, rule in enumerate(rules):
        if any(need.search(text) for need in rule.needs):
            found.setdefault(number, {}).setdefault(text, place)


def main() -> None:
    result = Result()
    if SAMPLE.stat().st_size > MAX_READ:
        result.incomplete(f"apps above {MAX_READ // MB} MB are not read")
    elif not SAMPLE.stat().st_size:
        result.incomplete("the file is empty")
    else:
        data = SAMPLE.read_bytes()
        if data[:4] == b"dex\n" or request()["type"] == "android/dex":
            read_code(data, result)
        else:
            App(data, result).run()
    result.save()


if __name__ == "__main__":
    main()
