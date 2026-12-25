"""Entry point for the ``deadduck`` command."""

import argparse
from collections.abc import Sequence

from deadduck import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deadduck",
        description="Analyse suspicious files privately and link every finding to its evidence.",
    )
    parser.add_argument("--version", action="version", version=f"deadduck {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
