"""Looks for the ways a document can run something, and gives back what is inside it."""

from deadduck_plugin import SAMPLE, request

from deadduck.plugins.office.check import MB, OLE, Check
from deadduck.plugins.office.new import check_zip
from deadduck.plugins.office.old import check_ole
from deadduck.plugins.office.text import onenote, rtf

LARGEST = 200 * MB


def main() -> None:
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    check = Check(data)
    if SAMPLE.stat().st_size > LARGEST:
        check.result.incomplete(f"only the first {LARGEST // MB} MB were read")
    kind = request()["type"] or ""
    if not data:
        pass
    elif kind == "document/rtf":
        rtf(check)
    elif kind == "document/onenote":
        onenote(check)
    elif data.startswith(OLE):
        check_ole(check)
    else:
        check_zip(check)
    check.result.save()


if __name__ == "__main__":
    main()
