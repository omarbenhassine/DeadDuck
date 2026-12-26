"""Lists what a Windows or Linux program is able to do, using capa."""

from pathlib import Path

from deadduck_plugin import SAMPLE, Result, function, json_from, offset, request

from deadduck.plugins.capa.report import MB, capabilities, limitations

REPORT = Path("/tmp/report.json")  # noqa: S108 - private to this container
LARGEST = 10 * MB  # above this, capa needs hours


def analyse(result: Result) -> None:
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result.incomplete(f"programs above {LARGEST // MB} MB take capa too long")
        return
    command = ["capa", "--quiet", "--json", "--rules", "/opt/capa-rules"]
    command += ["--signatures", "/opt/capa-sigs", str(SAMPLE)]
    if request()["type"] == "linux/elf":
        # Many Linux programs do not say which system they are for, and capa then gives up.
        command[1:1] = ["--os", "linux"]
    report = json_from(result, "capa", command, REPORT)
    if report is None:
        return

    for limitation in limitations(report):
        result.incomplete(f"capa saw only part of the program ({limitation})")
    found = list(capabilities(report))
    result.facts["functions"] = len(
        report["meta"]["analysis"].get("layout", {}).get("functions", [])
    )
    base = report["meta"]["analysis"].get("base_address", {})
    if base.get("type") == "absolute":
        result.facts["base"] = base["value"]  # the addresses of functions count from here
    result.facts["capabilities"] = [
        {"name": item.name, "group": item.namespace, "count": item.count} for item in found
    ]
    for item in found:
        result.finding(
            item.name[0].upper() + item.name[1:],
            item.severity,
            item.confidence,
            [function(place) for place in item.functions] or [offset(0, min(size, 64))],
            item.attack,
            rule=f"capa/{item.namespace}".rstrip("/"),
        )


def main() -> None:
    result = Result()
    analyse(result)
    result.save()


if __name__ == "__main__":
    main()
