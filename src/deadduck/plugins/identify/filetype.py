"""Decides what a file is.

Fixed signatures are trusted first, because a file cannot work without them. Magika, a small
machine-learning model, decides the rest, which is mostly text. When neither is sure, the answer
is "unknown".
"""

import re
import struct

from deadduck_parts import is_firmware

HEAD = 64 * 1024

# Where each signature sits, the signature, and the type. More specific ones come first.
SIGNATURES = [
    (0, b"\x7fELF", "linux/elf"),
    (0, b"%PDF-", "document/pdf"),
    (0, b"{\\rt", "document/rtf"),  # Word does not need the "f", and attackers know it
    (0, b"7z\xbc\xaf\x27\x1c", "archive/7z"),
    (0, b"Rar!\x1a\x07", "archive/rar"),
    (0, b"\x1f\x8b\x08", "archive/gzip"),
    (0, b"BZh", "archive/bzip2"),
    (0, b"\xfd7zXZ\x00", "archive/xz"),
    (0, b"\x28\xb5\x2f\xfd", "archive/zstd"),
    (0, b"MSCF\x00\x00\x00\x00", "archive/cab"),
    (0, b"MSWIM\x00\x00\x00", "archive/wim"),
    (0, b"vhdxfile", "archive/vhdx"),
    (0, b"conectix", "archive/vhd"),
    (0, b"KDMV", "archive/vmdk"),
    (0, b"QFI\xfb", "archive/qcow2"),
    (0, b"ANDROID!", "firmware/image"),
    (7, b"**ACE**", "archive/ace"),
    (0, b"\x60\xea", "archive/arj"),
    (257, b"ustar", "archive/tar"),
    (0x8001, b"CD001", "archive/iso"),
    (0x8001, b"BEA01", "archive/udf"),
    (3, b"NTFS    ", "archive/ntfs-image"),
    (54, b"FAT", "archive/fat-image"),
    (82, b"FAT32", "archive/fat-image"),
    (512, b"EFI PART", "archive/disk-image"),
    (0, b"\xed\xab\xee\xdb", "linux/rpm"),
    (0, b"!<arch>\ndebian", "linux/deb"),
    (0, b"!<arch>\n", "archive/ar"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00", "windows/lnk"),
    (0, b"ElfFile\x00", "windows/event-log"),
    (0, b"regf", "windows/registry-hive"),
    (0, b"ITSF", "windows/chm"),
    (0, b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3", "document/onenote"),
    (0, b"#@~^", "script/encoded"),
    (0, b"dex\n", "android/dex"),
    (0, b"\x00asm", "web/wasm"),
    (0, b"\xcf\xfa\xed\xfe", "macos/macho"),
    (0, b"\xce\xfa\xed\xfe", "macos/macho"),
    (0, b"xar!", "macos/pkg"),
    (0, b"bplist00", "macos/plist"),
    (0, b"FasdUAS", "script/applescript"),
    (0, b"pbzx", "archive/pbzx"),
    (0, b"070701", "archive/cpio"),
    (0, b"070702", "archive/cpio"),
    (0, b"070707", "archive/cpio"),
    (0, b"\xd4\xc3\xb2\xa1", "capture/pcap"),
    (0, b"\xa1\xb2\xc3\xd4", "capture/pcap"),
    (0, b"\x4d\x3c\xb2\xa1", "capture/pcap"),
    (0, b"\xa1\xb2\x3c\x4d", "capture/pcap"),
    (0, b"\x0a\x0d\x0d\x0a", "capture/pcapng"),
    (0, b"PAGEDU64", "memory/windows-crash-dump"),
    (0, b"PAGEDUMP", "memory/windows-crash-dump"),
    (0, b"EMiL", "memory/lime"),
    (0, b"SQLite format 3\x00", "data/sqlite"),
    (0, b"\x89PNG\r\n\x1a\n", "image/png"),
    (0, b"\xff\xd8\xff", "image/jpeg"),
    (0, b"GIF8", "image/gif"),
]

# Magika's names, where DeadDuck's differ or a group is needed.
MAGIKA = {
    "txt": "text/plain",
    "empty": "empty",
    "unknown": "unknown",
    "powershell": "script/powershell",
    "javascript": "script/javascript",
    "typescript": "script/javascript",
    "vba": "script/vbscript",
    "batch": "script/batch",
    "python": "script/python",
    "shell": "script/shell",
    "autoit": "script/autoit",
    "autohotkey": "script/autohotkey",
    "php": "script/php",
    "perl": "script/perl",
    "ruby": "script/ruby",
    "lua": "script/lua",
    "asp": "script/asp",
    "html": "web/html",
    "svg": "web/svg",
    "internetshortcut": "web/url-shortcut",
    "mht": "web/mht",
    "crx": "web/browser-extension",
    "xpi": "web/browser-extension",
    "eml": "email/eml",
    "outlook": "email/msg",
    "winregistry": "windows/registry-script",
    "msi": "windows/msi",
    "macho": "macos/macho",
    "dmg": "macos/dmg",
    "javabytecode": "java/class",
    "pythonbytecode": "script/python-bytecode",
    "lha": "archive/lha",
    "iso": "archive/iso",
    "tar": "archive/tar",
    "xml": "text/xml",
    "json": "text/json",
    "jsonl": "text/json",
    "csv": "text/csv",
    "ini": "text/ini",
    "yaml": "text/yaml",
    "markdown": "text/markdown",
    "pickle": "data/python-pickle",
}
OLE = {
    "doc": "document/doc",
    "xls": "document/xls",
    "ppt": "document/ppt",
    "msi": "windows/msi",
    "outlook": "email/msg",
}
# A part that each kind of OLE file cannot do without.
OLE_PARTS = {
    # "_StringPool", in the way MSI packs names.
    "msi": "\u4840\u3f3f\u4577\u446c\u3e6a\u44b2\u482f",
    "outlook": "__properties_version1.0",
    "doc": "WordDocument",
    "xls": "Workbook",
    "ppt": "PowerPoint Document",
}
# A ZIP-based type counts only if the file it cannot do without is really there.
ZIP = {
    "docx": ("document/docx", b"word/"),
    "xlsx": ("document/xlsx", b"xl/"),
    "xlsb": ("document/xlsb", b"xl/"),
    "pptx": ("document/pptx", b"ppt/"),
    "odt": ("document/odt", b"mimetype"),
    "ods": ("document/ods", b"mimetype"),
    "odp": ("document/odp", b"mimetype"),
    "apk": ("android/apk", b"AndroidManifest.xml"),
    "jar": ("java/jar", b"META-INF/"),
}

# Presentations often hold a workbook, so they come before those.
ZIP_PARTS = [
    ("windows/msix", (b"AppxManifest.xml", b"AppxBlockMap.xml")),
    ("document/docx", (b"[Content_Types].xml", b"word/document.xml")),
    ("document/pptx", (b"[Content_Types].xml", b"ppt/presentation.xml")),
    ("document/xlsx", (b"[Content_Types].xml", b"xl/workbook.xml")),
    ("document/xlsb", (b"[Content_Types].xml", b"xl/workbook.bin")),
    ("document/odt", (b"mimetypeapplication/vnd.oasis.opendocument.text",)),
    ("document/ods", (b"mimetypeapplication/vnd.oasis.opendocument.spreadsheet",)),
    ("document/odp", (b"mimetypeapplication/vnd.oasis.opendocument.presentation",)),
]

# What the report of a CAPE sandbox always has. Its size and order differ between versions.
CAPE = (b'"info"', b'"target"', b'"signatures"', b'"malscore"')

# A comment ends at the first chance. A looser pattern would try every way to share out a thousand
# comments, which never ends.
COMMENT = r"<!--(?:(?!-->).)*+-->"
# What can come before the first element of an XML file.
XML_START = rf"(?:<\?xml[^>]*>\s*)?(?:{COMMENT}\s*)*+"

# The body of an email is often only a part of a page: words, then the first tag. No code may come
# before that tag, so a script that writes a page stays a script.
PART_OF_PAGE = (
    rb"\A(?:[^<>={}();$\"`|&]|&#?\w+;|&|" + COMMENT.encode() + rb"){0,2000}+<(?:"
    rb"(?:p|div|span|br|hr|table|tbody|tr|td|center|font|b|i|u|strong|em|h[1-6]|ul|ol|li|img|form"
    rb"|input|button|iframe|style|meta|title|base|script|section|article|blockquote)(?=[\s/>])"
    rb"|a\s[^<>]*\bhref\s*=)[^<>]*>"
)
PAGE = re.compile(PART_OF_PAGE, re.IGNORECASE | re.DOTALL)

# Short scripts look like plain text to the model, so obvious ones are recognised by their words.
SCRIPTS = [
    ("macos/plist", rf"\A\s*{XML_START}(?:<!doctype\s+plist\b[^>]*>\s*)?<plist\b".encode()),
    (
        "macos/installer-steps",
        rf"\A\s*{XML_START}<(?:installer-(?:gui-)?script|pkg-info)\b".encode(),
    ),
    ("script/hta", rb"<hta:application\b"),
    ("script/wsf", rb"<(?:job|package|scriptlet)\b[^>]*>.*<script\b"),
    ("script/shell", rb"\A#![^\n]*\b(?:ba|da|z|k|a)?sh\b"),
    ("script/python", rb"\A#![^\n]*\bpython"),
    ("script/applescript", rb"\A#![^\n]*\bosascript"),
    ("web/html", rf"\A\s*(?:{COMMENT}\s*)?<(?:!doctype\s+html|html|head|body)\b".encode()),
    ("web/html", PART_OF_PAGE),
    (
        "web/svg",
        rf"\A\s*{XML_START}(?:<!doctype\s+svg[^>]*>\s*)?(?:{COMMENT}\s*)*+<svg\b".encode(),
    ),
    (
        "script/powershell",
        rb"\b(?:invoke-(?:expression|webrequest|command)|start-process|new-object\s|frombase64string"
        rb"|write-host|set-executionpolicy|add-type|\[system\.|\[convert\]::|param\s*\()|\biex\b"
        rb"|\$\w+\s*=\s*\[",
    ),
    (
        "script/batch",
        rb"^\s*@?echo\s+off\b|^\s*(?:set\s+/a|setlocal|goto\s+:?\w+)\b|%~dp0|%comspec%",
    ),
    (
        "script/applescript",
        rb"\bdo\s+shell\s+script\b|\btell\s+app(?:lication)?\s+\"|\bdisplay\s+dialog\s+\"",
    ),
    # Both languages use the same objects of Windows, but only one of them says it like this.
    ("script/javascript", rb"\bnew\s+activexobject\b|^\s*var\s+\w+\s*="),
    (
        "script/vbscript",
        rb"\b(?:wscript\.\w+|createobject\s*\(|on\s+error\s+resume\s+next|end\s+(?:sub|function))"
        rb"|^\s*dim\s+\w+|\bexecute(?:global)?\s*\(",
    ),
    (
        "script/javascript",
        rb"\bnew\s+activexobject\b|\b(?:var|let|const)\s+\w+\s*=|\bfunction\s*\w*\s*\(|\beval\s*\("
        rb"|\bdocument\.write\b|string\.fromcharcode",
    ),
    (
        "script/python",
        rb"^(?:import\s+[\w.]+(?:\s*,\s*[\w.]+)*|from\s+[\w.]+\s+import\b[^\n]*)\s*(?:$|;)"
        rb"|\bexec\s*\(\s*\(?_+\)?\s*\(|\b__import__\s*\(",
    ),
    (
        "script/shell",
        rb"^\s*(?:cd\s+/\w+\s*(?:\|\||&&|;)|(?:curl|wget)\s[^\n]*\|\s*(?:ba)?sh\b|chmod\s+[+\d]"
        rb"|export\s+\w+=|nohup\s|crontab\s)|/dev/tcp/|\bbase64\s+-(?:d|-decode)\b",
    ),
    # Whatever stands around them, these are what the checks of web pages look for.
    (
        "web/html",
        rb"<(?:form|iframe)\s[^<>]*>|<a\s[^<>]*\bhref\s*=|<meta\s[^<>]*\bhttp-equiv\s*=",
    ),
    ("script/batch", rb"^\s*(?:powershell|cmd|certutil|mshta|rundll32|regsvr32|curl)(?:\.exe)?\s"),
]
# A block of headers that names a sender and a subject.
# How every message begins: with the name of a header, or the "From " of a mailbox file.
HEADER = re.compile(rb"\s*(?:From |[!-9;-~]+[ \t]*:)")
MESSAGE = re.compile(
    rb"(?=(?:[\w-]+:[^\n]*\n(?:[ \t][^\n]*\n)*)*?from:)"
    rb"(?=(?:[\w-]+:[^\n]*\n(?:[ \t][^\n]*\n)*)*?subject:)",
    re.IGNORECASE,
)
# What browsers and Word write into a web page saved as one file.
WEB_PAGE = re.compile(rb"multipart/related|^snapshot-content-location:", re.I | re.M)
APPLE = ("macos/plist", "macos/installer-steps")
UNSURE = {"text/plain", "unknown", "text/ini", "text/csv"}


def windows_program(head: bytes) -> str | None:
    """The kind of Windows program, or None if this is not one."""
    if len(head) < 64:
        return None
    start = struct.unpack_from("<I", head, 60)[0]
    if head[start : start + 4] != b"PE\x00\x00" or len(head) < start + 94:
        return "windows/dos-program"
    characteristics = struct.unpack_from("<H", head, start + 22)[0]
    subsystem = struct.unpack_from("<H", head, start + 92)[0]
    if characteristics & 0x2000:
        return "windows/driver" if subsystem == 1 else "windows/dll"
    return "windows/driver" if subsystem == 1 else "windows/exe"


def as_text(head: bytes) -> bytes:
    """The text in UTF-8, whatever way Windows stored it."""
    if head.startswith(b"\xff\xfe") or (len(head) > 3 and head[1:4:2] == b"\x00\x00" and head[0]):
        return head.decode("utf-16-le", errors="ignore").lstrip("\ufeff").encode()
    if head.startswith(b"\xfe\xff"):
        return head.decode("utf-16-be", errors="ignore").lstrip("\ufeff").encode()
    return head.removeprefix(b"\xef\xbb\xbf")


def names_in_zip(whole: bytes) -> set[bytes]:
    """The files that a ZIP lists at its end. ``whole`` may lack a part in the middle."""
    end = whole.rfind(b"PK\x05\x06")
    if end < 0 or end + 22 > len(whole):
        return set()
    size, start = struct.unpack_from("<II", whole, end + 12)
    at = start if whole[start : start + 4] == b"PK\x01\x02" else end - size
    names = set()
    while at >= 0 and whole[at : at + 4] == b"PK\x01\x02" and at + 46 <= len(whole):
        name, extra, comment = struct.unpack_from("<HHH", whole, at + 28)
        names.add(whole[at + 46 : at + 46 + name])
        at += 46 + name + extra + comment
    return names


def by_signature(head: bytes, whole: bytes, guess: str) -> str | None:
    if head.startswith(b"MZ") and (kind := windows_program(head)):
        return kind
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        names = names_in_zip(whole)
        if b"AndroidManifest.xml" in names and names & {b"classes.dex", b"resources.arsc"}:
            return "android/apk"
        if guess == "apk" and names:
            guess = "zip"  # An archive with an app in it has these names further inside.
        kind, proof = ZIP.get(guess, ("", b""))
        if kind and proof in whole:
            return kind
        # The model does not know every variant, such as documents with macros.
        found = [kind for kind, parts in ZIP_PARTS if all(part in whole for part in parts)]
        return found[0] if found else "archive/zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        # An Excel table inside a Word file brings its own part along, so the model decides then.
        found = [name for name, part in OLE_PARTS.items() if part.encode("utf-16-le") in whole]
        if found and guess not in found:
            guess = found[0]
        return OLE.get(guess, "document/ole")
    if head.startswith(b"\xca\xfe\xba\xbe"):
        # Java and universal macOS programs share this signature. Java's version is above 43.
        return "macos/macho" if len(head) > 7 and head[7] < 43 else "java/class"
    # An Apple disk image is known by its end. Its beginning is packed, and looks like it.
    image = "macos/dmg" if whole[-512:-508] == b"koly" else None
    for start, signature, kind in SIGNATURES:
        if head[start : start + len(signature)] == signature:
            return image if image and kind.startswith("archive/") else kind
    if image:
        return image
    if whole[-512:-504] == b"conectix":
        return "archive/vhd"
    return "archive/disk-image" if has_partitions(head) else None


def has_partitions(head: bytes) -> bool:
    """Whether this is a copy of a whole disk, with its old kind of table at the start."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return False
    rows = [struct.unpack_from("<B3xB3xII", head, 446 + 16 * number) for number in range(4)]
    used = [row for row in rows if row != (0, 0, 0, 0)]
    return bool(used) and all(
        state in (0, 0x80) and kind and start and size for state, kind, start, size in used
    )


def is_cape(head: bytes, whole: bytes) -> bool:
    # No script can begin like this, so a script cannot pass for a report.
    begins = re.match(rb"(?:\xef\xbb\xbf)?\s*\{\s*\"\w+\"\s*:", head)
    return begins is not None and all(part in whole for part in CAPE)


def is_recording(head: bytes) -> bool:
    """Whether this is what Tracee recorded in a Linux guest, one event on each line."""
    first = head.partition(b"\n")[0]
    if first.startswith(b'{"deadduck_recording":'):
        return True
    return first.startswith(b'{"timestamp":') and b'"threadEntityId":' in first


def by_words(head: bytes) -> str | None:
    text = as_text(head)
    if MESSAGE.match(text):
        return "email/eml"
    for kind, pattern in SCRIPTS:
        if re.search(pattern, text, re.IGNORECASE | re.MULTILINE | re.DOTALL):
            return kind
    return None


def decide(head: bytes, whole: bytes, guess: str, group: str, score: float) -> str:
    """The type, from the start of the file, all of it, and what Magika made of it."""
    kind = _decide(head, whole, guess, group, score)
    # The makers of devices put headers of their own in front, which nobody else knows.
    doubtful = kind == "unknown" or (kind.startswith("data/") and kind != "data/sqlite")
    return "firmware/image" if doubtful and is_firmware(whole) else kind


def _decide(head: bytes, whole: bytes, guess: str, group: str, score: float) -> str:
    if not whole:
        return "empty"
    if kind := by_signature(head, whole, guess):
        return kind
    if is_cape(head, whole):
        return "sandbox/cape"
    if is_recording(head):
        return "sandbox/tracee"
    if head.startswith(b'{"volatility":'):
        return "memory/volatility"
    if guess in ZIP or guess in OLE or guess in ("pebin", "elf", "zip", "pdf", "rtf", "lnk"):
        return "unknown"  # The model saw a likeness, but the file lacks what it needs to work.
    kind = MAGIKA.get(guess)
    if kind is None:
        name = re.sub(r"[^a-z0-9.+-]", "", guess.lower())
        kind = {"code": "code/", "image": "image/", "audio": "audio/", "video": "video/"}.get(
            group, "data/"
        ) + (name or "unknown")
    if kind == "email/eml" and not HEADER.match(as_text(head)):
        return "text/plain"  # A quoted message inside a text is no message.
    if kind == "web/mht" and MESSAGE.match(as_text(head)) and not WEB_PAGE.search(head):
        return "email/eml"  # The model takes short emails with attachments for saved web pages.
    if kind in ("web/html", "text/xml", "script/vbscript"):
        found = by_words(head)
        if found in ("script/hta", "script/wsf", "web/svg", *APPLE):
            return found
    if kind.startswith("code/") and is_text(head) and PAGE.match(as_text(head)):
        return "web/html"  # The model takes a part of a page for a template.
    if (kind in UNSURE or score < 0.5) and is_text(head):
        return by_words(head) or (kind if kind.startswith("text/") else "text/plain")
    return kind if score >= 0.5 else "unknown"


def is_text(head: bytes) -> bool:
    text = as_text(head)
    odd = sum(1 for byte in text[:4096] if byte < 32 and byte not in b"\t\n\r\x0c\x1b")
    return bool(text) and odd == 0
