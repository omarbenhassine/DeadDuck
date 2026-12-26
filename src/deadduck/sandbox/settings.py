"""Reads ``sandbox.toml`` from the DeadDuck folder: which sandbox to use, and what it may do."""

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

FILE = "sandbox.toml"
MODES = ("simulated", "off", "live")
# What CAPE calls them. A live network has no default: it needs a line of its own.
ROUTES = {"simulated": "inetsim", "off": "drop"}
WORD = re.compile(r"[\w.:-]{1,64}", re.ASCII)
GUIDE = "docs/sandbox.md"


class SandboxError(Exception):
    """The sandbox cannot be used, or did not do what was asked."""


@dataclass(frozen=True)
class Settings:
    address: str
    token: str = field(repr=False)
    routes: dict[str, str]
    certificate: str = ""  # the authority that signed the sandbox's own certificate

    def route(self, mode: str) -> str:
        if mode not in self.routes:
            raise SandboxError(
                f'{FILE} has no route for the network mode "{mode}", so it is not allowed'
            )
        return self.routes[mode]


def load(home: Path) -> Settings:
    path = home / FILE
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise SandboxError(f"no sandbox is set up. {GUIDE} says how to write {path}") from None
    except (OSError, UnicodeDecodeError) as error:
        raise SandboxError(f"{path} cannot be read ({error})") from None
    if path.stat().st_mode & 0o077:
        raise SandboxError(f"{path} holds a token, and others can read it. Run: chmod 600 {path}")
    try:
        return parse(tomllib.loads(text))
    except (tomllib.TOMLDecodeError, SandboxError) as error:
        raise SandboxError(f"{path}: {error}") from None


def parse(table: dict[str, Any]) -> Settings:
    cape = table.get("cape")
    if not isinstance(cape, dict) or set(table) != {"cape"}:
        raise SandboxError("it must have one part, [cape]")
    if unknown := set(cape) - {"address", "token", "routes", "certificate"}:
        raise SandboxError(f"unknown setting {sorted(unknown)[0]!r}")
    texts = {name: cape.get(name, "") for name in ("address", "token", "certificate")}
    if not all(isinstance(value, str) for value in texts.values()):
        raise SandboxError("address, token and certificate must be texts")
    address = texts["address"].rstrip("/")
    try:
        parts = urlsplit(address)
        good = parts.scheme in ("http", "https") and parts.hostname and (parts.port or 1)
    except ValueError:
        good = False
    if not good or parts.path or parts.query or parts.fragment or "@" in parts.netloc:
        raise SandboxError("the address must look like http://192.168.56.10:8000")
    if not re.fullmatch(r"[\x21-\x7e]*", texts["token"]):
        raise SandboxError("the token has characters that no token has")
    routes = {**ROUTES, **_routes(cape.get("routes", {}))}
    return Settings(address, texts["token"], routes, texts["certificate"])


def _routes(given: Any) -> dict[str, str]:
    if not isinstance(given, dict) or set(given) - set(MODES):
        raise SandboxError(f"the routes must be named {', '.join(MODES)}")
    for mode, route in given.items():
        if not isinstance(route, str) or not WORD.fullmatch(route):
            raise SandboxError(f"the route for {mode} is badly formed")
    # A slip here would give a sample the internet without the warning that comes with it.
    for mode in ("simulated", "off"):
        if given.get(mode) in ("internet", "tor", given.get("live", "internet")):
            raise SandboxError(f"the route for {mode} leads to the internet")
    return dict(given)
