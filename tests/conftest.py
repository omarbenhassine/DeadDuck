import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--postgres", metavar="ADDRESS", help="run the unit tests with PostgreSQL")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Leave out what is about the other database."""
    other = "sqlite" if config.getoption("--postgres") else "postgres"
    out = [item for item in items if item.get_closest_marker(other)]
    config.hook.pytest_deselected(items=out)
    items[:] = [item for item in items if not item.get_closest_marker(other)]
