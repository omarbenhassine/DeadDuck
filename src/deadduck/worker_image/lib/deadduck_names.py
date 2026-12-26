"""Finds file names that are made to fool people or programs."""

import re
from collections.abc import Iterator

PROGRAMS = (
    "exe|scr|com|pif|cpl|bat|cmd|ps1|js|jse|vbs|vbe|wsf|wsh|hta|lnk|msi|msc|jar|dll|url|chm|iso|img"
)
DOCUMENTS = "pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp3|mp4|zip|html?|eml|invoice"
# Kinds that are hardly ever sent for a good reason, and run or open more files at once.
DANGEROUS = re.compile(
    r"\.(?:exe|scr|com|pif|cpl|bat|cmd|ps1|jse?|vb[es]|ws[fh]|hta|lnk|ms[ic]|jar|dll|url|chm|iso"
    r"|img|vhdx?|xll|wll|one|library-ms|search-ms)\s*$",
    re.I,
)
DOUBLE = re.compile(rf"\.(?:{DOCUMENTS})[\s_.\-]*\.(?:{PROGRAMS})$", re.I)
SPACES = re.compile(rf"\s{{8,}}\.?(?:{PROGRAMS})$", re.I)
TURNED = re.compile("[\u202a-\u202e\u2066-\u2069]")
OUTSIDE = re.compile(r"^(?:[\\/]|[A-Za-z]:)|(?:^|[\\/])\.\.(?:[\\/]|$)")


def tricks(name: str) -> Iterator[tuple[str, str, tuple[str, ...]]]:
    """What is wrong with a name: the claim, its severity and the ATT&CK techniques."""
    if TURNED.search(name):
        yield (
            "File name contains characters that reverse text, which hides its real ending",
            "high",
            ("T1036.002",),
        )
    if DOUBLE.search(name):
        yield (
            "File name has a harmless-looking ending before its real one",
            "high",
            ("T1036.007",),
        )
    if SPACES.search(name):
        yield "File name uses many spaces to push its real ending out of sight", "high", ("T1036",)
    if OUTSIDE.search(name):
        yield "File name points outside the folder it is unpacked to", "medium", ()
