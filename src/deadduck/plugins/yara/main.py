"""Matches the file against every installed YARA rule, and points to the bytes that matched."""

import json
from pathlib import Path

import yara_x
from deadduck_plugin import SAMPLE, Result, offset, request

from deadduck.plugins.yara.bundles import describe

RULES = Path("/rules.compiled")
MAX_EVIDENCE = 10  # for each rule
MAX_FINDINGS = 500


def main() -> None:
    result = Result()
    bundles = json.loads(RULES.with_suffix(".json").read_text(encoding="utf-8"))
    result.facts["bundles"] = {name: bundle["version"] for name, bundle in bundles.items()}
    size = SAMPLE.stat().st_size
    if size:
        with RULES.open("rb") as file:
            scanner = yara_x.Scanner(yara_x.Rules.deserialize_from(file))
        scanner.set_timeout(int(request()["limits"]["seconds"] * 0.7))
        scanner.max_matches_per_pattern(1000)
        try:
            matches = scanner.scan_file(str(SAMPLE)).matching_rules
        except yara_x.TimeoutError:
            matches = ()
            result.incomplete("time ran out before every rule was checked")
        except yara_x.ScanError as error:
            matches = ()
            result.incomplete(f"the rules could not be checked: {error}"[:300])
        if len(matches) > MAX_FINDINGS:
            result.incomplete(f"only the first {MAX_FINDINGS} matching rules were reported")
        for rule in sorted(matches, key=lambda r: (r.namespace, r.identifier))[:MAX_FINDINGS]:
            places = sorted(
                {(m.offset, m.length) for p in rule.patterns for m in p.matches if m.length}
            )
            about = describe(rule.identifier, rule.metadata)
            result.finding(
                about["claim"],
                about["severity"],
                about["confidence"],
                # A rule that only looks at the structure has no matching bytes to show.
                [offset(*place) for place in places[:MAX_EVIDENCE]] or [offset(0, min(size, 64))],
                tuple(about["attack"]),
                rule=f"{rule.namespace}/{rule.identifier}",
            )
    result.save()


if __name__ == "__main__":
    main()
