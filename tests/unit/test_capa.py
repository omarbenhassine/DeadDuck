from typing import Any

from deadduck.plugins.capa.report import capabilities, limitations, weight


def rule(namespace: str | None, *addresses: Any, **meta: Any) -> dict[str, Any]:
    return {"meta": {"namespace": namespace, **meta}, "matches": [[a, {}] for a in addresses]}


def at(value: int) -> dict[str, Any]:
    return {"type": "absolute", "value": value}


REPORT = {
    "rules": {
        "write file": rule("host-interaction/file-system/write", at(9), at(5), at(5)),
        "contain loop": rule(None, at(1), lib=True),
        "write file/0123": rule("host-interaction", at(1), is_subscope_rule=True),
        "inject thread": rule("host-interaction/process/inject", at(7), attack=[{"id": "T1055"}]),
        "contains PDB path": rule("executable/pe/pdb", {"type": "no address"}),
        "(internal) packer file limitation": rule("internal/limitation/static", at(0)),
    }
}


def test_capabilities_are_sorted_and_building_blocks_left_out() -> None:
    found = list(capabilities(REPORT))
    assert [item.name for item in found] == ["contains PDB path", "inject thread", "write file"]
    pdb, inject, write = found
    assert pdb.functions == ()
    assert (inject.severity, inject.attack) == ("medium", ("T1055",))
    assert (write.severity, write.count, write.functions) == ("info", 3, (5, 9))


def test_limitations_say_what_was_missed() -> None:
    assert limitations(REPORT) == ["packer"]


def test_weight_matches_whole_groups_only() -> None:
    assert weight("anti-analysis/anti-debugging/debugger-detection") == ("low", "low")
    assert weight("collection-of-things") == ("info", "medium")
