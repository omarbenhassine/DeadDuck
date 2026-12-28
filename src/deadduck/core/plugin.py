"""Plugin manifests: what a plugin is, what it accepts and what it asks for."""

import os
import re
import tomllib
from dataclasses import dataclass, field, fields
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import deadduck.plugins
from deadduck.core.worker import Limits

SUPPORTED_CONTRACTS = (1,)  # the current major version, and the previous one once there is one
PRODUCTS = frozenset({"type", "facts", "finding", "indicator", "artefact", "event"})
OPTIONAL = "DEADDUCK_OPTIONAL"
EXTRAS = frozenset({"team"})  # parts of DeadDuck that are off as well, but are no plugins
LEVELS = frozenset({"L0", "L1", "L2", "L4"})
NAME = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
TYPE = re.compile(r"[a-z0-9*]+(/[a-z0-9.+*-]+)?")


class ManifestError(Exception):
    pass


@dataclass(frozen=True)
class Manifest:
    name: str
    version: str
    contract: int
    accepts: tuple[str, ...]  # DeadDuck type names, where * matches anything
    level: str
    licence: str
    produces: frozenset[str]
    command: tuple[str, ...]
    limits: Limits = field(default_factory=Limits)
    slow: bool = False  # runs after the first verdict
    on_request: bool = False  # runs only on files that the analyst names, and is not a check
    optional: bool = False  # off unless the setting below names it, and not in the installer

    @property
    def image(self) -> str:
        return f"deadduck-{self.name}:{self.version}"

    def accepts_type(self, kind: str) -> bool:
        return any(fnmatchcase(kind, pattern) for pattern in self.accepts)

    def check_limits(self, ceiling: Limits) -> None:
        """Refuse a plugin that asks for more than the analyst's settings allow."""
        for item in fields(Limits):
            asked, allowed = getattr(self.limits, item.name), getattr(ceiling, item.name)
            if asked > allowed:
                raise ManifestError(
                    f"{self.name} asks for {item.name} = {asked}, but the settings allow {allowed}"
                )


def built_in() -> list[tuple[Manifest, Path]]:
    """DeadDuck's own plugins, each with the folder that holds its Dockerfile."""
    root = Path(next(iter(deadduck.plugins.__path__)))
    return [(load_manifest(path), path.parent) for path in sorted(root.glob("*/plugin.toml"))]


def _chosen() -> set[str]:
    return {name.strip() for name in os.environ.get(OPTIONAL, "").split(",")} - {""}


def chosen_extras() -> frozenset[str]:
    return EXTRAS & _chosen()


def switched_on() -> list[Manifest]:
    """The built-in plugins without the optional ones, unless DEADDUCK_OPTIONAL names them."""
    plugins, chosen = [plugin for plugin, _ in built_in()], _chosen()
    known = EXTRAS | {plugin.name for plugin in plugins if plugin.optional}
    if unknown := sorted(chosen - known):
        raise ManifestError(
            f"{OPTIONAL} names {', '.join(unknown)}, but there is only: {', '.join(sorted(known))}"
        )
    return [plugin for plugin in plugins if not plugin.optional or plugin.name in chosen]


def load_manifest(path: Path) -> Manifest:
    try:
        return parse_manifest(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ManifestError) as error:
        raise ManifestError(f"{path}: {error}") from error


def parse_manifest(text: str) -> Manifest:
    try:
        table = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ManifestError(f"not valid TOML: {error}") from error
    known = {item.name for item in fields(Manifest)} | {"network"}
    if unknown := sorted(set(table) - known):
        raise ManifestError(f"unknown setting: {', '.join(unknown)}")
    if missing := sorted(known - set(table) - {"limits", "slow", "on_request", "optional"}):
        raise ManifestError(f"missing setting: {', '.join(missing)}")

    contract = _typed(table, "contract", int)
    if contract not in SUPPORTED_CONTRACTS:
        raise ManifestError(f"contract {contract} is not supported by this DeadDuck")
    if table["network"] != "none":
        raise ManifestError('network must be "none"')
    level = _typed(table, "level", str)
    if level not in LEVELS:
        raise ManifestError(f"level must be one of {', '.join(sorted(LEVELS))}")
    produces = frozenset(_texts(table, "produces"))
    if unknown := sorted(produces - PRODUCTS):
        raise ManifestError(f"cannot produce {', '.join(unknown)}")
    accepts = _texts(table, "accepts")
    for pattern in accepts:
        if not TYPE.fullmatch(pattern):
            raise ManifestError(f"accepts: {pattern!r} is not a type name")
    return Manifest(
        name=_matching(table, "name", NAME),
        version=_matching(table, "version", VERSION),
        contract=contract,
        accepts=accepts,
        level=level,
        licence=_typed(table, "licence", str),
        produces=produces,
        command=_texts(table, "command"),
        limits=_limits(_typed(table, "limits", dict) if "limits" in table else {}),
        slow=_typed(table, "slow", bool) if "slow" in table else False,
        on_request=_typed(table, "on_request", bool) if "on_request" in table else False,
        optional=_typed(table, "optional", bool) if "optional" in table else False,
    )


def _typed[T](table: dict[str, Any], key: str, kind: type[T]) -> T:
    value = table[key]
    # bool is a kind of int in Python, but "contract = true" is a mistake.
    if type(value) is not kind or value == "":
        raise ManifestError(f"{key} must be a {kind.__name__}")
    return value


def _matching(table: dict[str, Any], key: str, pattern: re.Pattern[str]) -> str:
    value = _typed(table, key, str)
    if not pattern.fullmatch(value):
        raise ManifestError(f"{key} {value!r} is badly formed")
    return value


def _texts(table: dict[str, Any], key: str) -> tuple[str, ...]:
    values = _typed(table, key, list)
    if not values or not all(isinstance(value, str) and value for value in values):
        raise ManifestError(f"{key} must be a list of texts")
    return tuple(values)


def _limits(table: dict[str, Any]) -> Limits:
    if unknown := sorted(set(table) - {item.name for item in fields(Limits)}):
        raise ManifestError(f"unknown limit: {', '.join(unknown)}")
    for key, value in table.items():
        whole = key not in ("seconds", "processors")
        if type(value) is not int and (whole or type(value) is not float):
            raise ManifestError(f"limit {key} must be a number")
        if not 0 < value < 1_000_000:
            raise ManifestError(f"limit {key} is out of range")
    return Limits(**table)
